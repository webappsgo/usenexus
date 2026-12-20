package mailauth

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/mail"
	"net/netip"
	"strings"
	"time"

	"github.com/emersion/go-msgauth/dkim"
	"github.com/rest-mail/go-spf/pkg/spf"
	"golang.org/x/net/idna"
)

const (
	defaultLookupTimeout = 5 * time.Second
	maxDKIMVerifications = 10
)

type DNS interface {
	spf.Resolver
	LookupTXT(context.Context, string) ([]string, error)
}

type Result struct {
	SPF         string
	SPFDomain   string
	DKIM        string
	DKIMDomains []string
	DMARC       string
	DMARCPolicy string
	Temporary   bool
}

type Checker struct {
	DNS      DNS
	Timeout  time.Duration
	Receiver string
}

func (c Checker) Check(ctx context.Context, remoteIP netip.Addr, helo, mailFrom string, rawMessage []byte) Result {
	result := Result{SPF: "none", DKIM: "none", DMARC: "none"}
	if c.DNS == nil {
		result.SPF, result.DKIM, result.DMARC, result.Temporary = "temperror", "temperror", "temperror", true
		return result
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = defaultLookupTimeout
	}
	checkCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	spfOptions := &spf.Options{Resolver: c.DNS, Timeout: timeout, Receiver: c.Receiver}
	mailbox := strings.TrimSpace(mailFrom)
	if !remoteIP.IsValid() {
		result.SPF = "permerror"
	} else if mailbox == "" {
		check := spf.CheckHELO(checkCtx, remoteIP, helo, spfOptions)
		result.SPF = string(check.Result)
	} else {
		check := spf.CheckMailFrom(checkCtx, remoteIP, mailbox, helo, spfOptions)
		result.SPF = string(check.Result)
		if at := strings.LastIndex(mailbox, "@"); at >= 0 {
			if domain, domainErr := idna.Lookup.ToASCII(strings.TrimSuffix(strings.ToLower(mailbox[at+1:]), ".")); domainErr == nil {
				result.SPFDomain = domain
			}
		}
	}
	if result.SPF == "temperror" || errors.Is(checkCtx.Err(), context.DeadlineExceeded) {
		result.SPF = "temperror"
		result.Temporary = true
	}
	verifications, err := dkim.VerifyWithOptions(bytes.NewReader(rawMessage), &dkim.VerifyOptions{
		MaxVerifications: maxDKIMVerifications,
		LookupTXT: func(name string) ([]string, error) {
			return c.DNS.LookupTXT(checkCtx, name)
		},
	})
	if err != nil && !errors.Is(err, dkim.ErrTooManySignatures) {
		if checkCtx.Err() != nil || isTemporaryDNSError(err) {
			result.DKIM = "temperror"
			result.Temporary = true
		} else {
			result.DKIM = "permerror"
		}
	} else if len(verifications) > 0 {
		result.DKIM = "fail"
		sawTemporaryDKIMError := false
		for _, verification := range verifications {
			if verification.Err == nil {
				result.DKIM = "pass"
				result.DKIMDomains = append(result.DKIMDomains, strings.ToLower(verification.Domain))
				continue
			}
			if dkim.IsTempFail(verification.Err) {
				sawTemporaryDKIMError = true
			}
		}
		if result.DKIM != "pass" && sawTemporaryDKIMError {
			result.DKIM = "temperror"
			result.Temporary = true
		}
	}
	dmarcResult := checkDMARC(checkCtx, c.DNS, rawMessage, result)
	result.DMARC = dmarcResult.Result
	result.DMARCPolicy = dmarcResult.Policy
	if result.DMARC == "temperror" {
		result.Temporary = true
	}
	return result
}

type dmarcPolicy struct {
	domain string
	org    string
	p      string
	sp     string
	np     string
	adkim  string
	aspf   string
	psd    string
}

type dmarcEvaluation struct {
	Result string
	Policy string
}

func checkDMARC(ctx context.Context, dns DNS, raw []byte, auth Result) dmarcEvaluation {
	message, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return dmarcEvaluation{Result: "permerror"}
	}
	fromValues := message.Header["From"]
	if len(fromValues) != 1 {
		return dmarcEvaluation{Result: "permerror"}
	}
	from, err := mail.ParseAddress(fromValues[0])
	if err != nil {
		return dmarcEvaluation{Result: "permerror"}
	}
	at := strings.LastIndex(from.Address, "@")
	if at < 0 || at == len(from.Address)-1 {
		return dmarcEvaluation{Result: "permerror"}
	}
	authorDomain, err := idna.Lookup.ToASCII(strings.TrimSuffix(strings.ToLower(from.Address[at+1:]), "."))
	if err != nil {
		return dmarcEvaluation{Result: "permerror"}
	}
	policy, found, err := discoverDMARCPolicy(ctx, dns, authorDomain)
	if err != nil {
		return dmarcEvaluation{Result: "temperror"}
	}
	if !found {
		return dmarcEvaluation{Result: "none"}
	}
	domainPolicies := map[string]dmarcPolicy{authorDomain: policy}
	domainErrors := make(map[string]error)
	lookupDomain := func(domain string) (dmarcPolicy, error) {
		domain = strings.TrimSuffix(strings.ToLower(domain), ".")
		if cached, ok := domainPolicies[domain]; ok {
			return cached, nil
		}
		if cachedErr, ok := domainErrors[domain]; ok {
			return dmarcPolicy{}, cachedErr
		}
		resolved, _, resolveErr := discoverDMARCPolicy(ctx, dns, domain)
		if resolveErr != nil {
			domainErrors[domain] = resolveErr
			return dmarcPolicy{}, resolveErr
		}
		domainPolicies[domain] = resolved
		return resolved, nil
	}
	identifierAligned := func(identifier, mode string) (bool, error) {
		identifier, normalizeErr := idna.Lookup.ToASCII(strings.TrimSuffix(strings.ToLower(identifier), "."))
		if normalizeErr != nil || identifier == "" {
			return false, nil
		}
		if authorDomain == identifier {
			return true, nil
		}
		if mode == "s" {
			return false, nil
		}
		identifierPolicy, lookupErr := lookupDomain(identifier)
		if lookupErr != nil {
			return false, lookupErr
		}
		return strings.EqualFold(policy.org, identifierPolicy.org), nil
	}
	if auth.SPF == "pass" {
		aligned, alignmentErr := identifierAligned(auth.SPFDomain, policy.aspf)
		if alignmentErr != nil {
			return dmarcEvaluation{Result: "temperror", Policy: policy.p}
		}
		if aligned {
			return dmarcEvaluation{Result: "pass", Policy: policy.p}
		}
	}
	for _, domain := range auth.DKIMDomains {
		aligned, alignmentErr := identifierAligned(domain, policy.adkim)
		if alignmentErr != nil {
			return dmarcEvaluation{Result: "temperror", Policy: policy.p}
		}
		if aligned {
			return dmarcEvaluation{Result: "pass", Policy: policy.p}
		}
	}
	if ctx.Err() != nil {
		return dmarcEvaluation{Result: "temperror", Policy: policy.p}
	}
	return dmarcEvaluation{Result: "fail", Policy: policy.p}
}

func discoverDMARCPolicy(ctx context.Context, dns DNS, domain string) (dmarcPolicy, bool, error) {
	domain = strings.TrimSuffix(strings.ToLower(domain), ".")
	labels := strings.Split(domain, ".")
	if len(labels) < 2 || len(labels) > 127 {
		return dmarcPolicy{org: domain}, false, nil
	}
	lookup := func(name string) (dmarcPolicy, bool, error) {
		records, err := dns.LookupTXT(ctx, "_dmarc."+name)
		if err != nil {
			var dnsErr *net.DNSError
			if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
				return dmarcPolicy{}, false, nil
			}
			return dmarcPolicy{}, false, err
		}
		var valid []dmarcPolicy
		for _, record := range records {
			if parsed, ok := parseDMARCPolicy(name, record); ok {
				valid = append(valid, parsed)
			}
		}
		if len(valid) != 1 {
			return dmarcPolicy{}, false, nil
		}
		return valid[0], true, nil
	}
	var records []dmarcPolicy
	appendRecord := func(candidate string) error {
		policy, ok, lookupErr := lookup(candidate)
		if lookupErr != nil {
			return lookupErr
		}
		if ok {
			records = append(records, policy)
		}
		return nil
	}
	if err := appendRecord(domain); err != nil {
		return dmarcPolicy{}, false, err
	}
	if len(labels) <= 8 {
		labels = labels[1:]
	} else {
		labels = labels[len(labels)-7:]
	}
	for queries := 1; len(labels) > 0 && queries < 8; queries++ {
		if err := appendRecord(strings.Join(labels, ".")); err != nil {
			return dmarcPolicy{}, false, err
		}
		if len(labels) == 1 {
			break
		}
		labels = labels[1:]
	}
	if len(records) == 0 {
		return dmarcPolicy{org: domain}, false, nil
	}
	org := domain
	for _, candidate := range records {
		if candidate.psd == "n" {
			org = candidate.domain
			break
		}
	}
	if org == domain {
		for index, candidate := range records {
			if candidate.psd == "y" && index > 0 {
				org = oneLabelBelow(domain, candidate.domain)
				break
			}
		}
	}
	if org == domain {
		selected := records[0]
		for _, candidate := range records[1:] {
			if len(strings.Split(candidate.domain, ".")) < len(strings.Split(selected.domain, ".")) {
				selected = candidate
			}
		}
		org = selected.domain
	}
	var policy dmarcPolicy
	policyFound := false
	for _, candidate := range records {
		if candidate.domain == domain {
			policy, policyFound = candidate, true
			break
		}
	}
	if !policyFound {
		for _, candidate := range records {
			if candidate.domain == org || candidate.psd == "y" && strings.HasSuffix(domain, "."+candidate.domain) {
				policy, policyFound = candidate, true
				break
			}
		}
	}
	if !policyFound {
		return dmarcPolicy{org: org}, false, nil
	}
	policy.org = org
	policy.p = selectDMARCSubdomainPolicy(policy, domain)
	return policy, true, nil
}

func parseDMARCPolicy(domain, raw string) (dmarcPolicy, bool) {
	parts := strings.Split(raw, ";")
	if len(parts) == 0 {
		return dmarcPolicy{}, false
	}
	firstName, firstValue, ok := strings.Cut(strings.TrimSpace(parts[0]), "=")
	if !ok || strings.TrimSpace(firstName) != "v" || strings.TrimSpace(firstValue) != "DMARC1" {
		return dmarcPolicy{}, false
	}
	policy := dmarcPolicy{domain: domain, p: "none", adkim: "r", aspf: "r", psd: "u"}
	seen := map[string]bool{"v": true}
	for _, part := range parts[1:] {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		name, value, ok := strings.Cut(part, "=")
		if !ok {
			return dmarcPolicy{}, false
		}
		name = strings.TrimSpace(name)
		value = strings.TrimSpace(value)
		if name == "" || seen[name] {
			return dmarcPolicy{}, false
		}
		seen[name] = true
		switch name {
		case "p", "sp", "np":
			if value != "none" && value != "quarantine" && value != "reject" {
				return dmarcPolicy{}, false
			}
			switch name {
			case "p":
				policy.p = value
			case "sp":
				policy.sp = value
			case "np":
				policy.np = value
			}
		case "adkim", "aspf":
			if value != "r" && value != "s" {
				return dmarcPolicy{}, false
			}
			if name == "adkim" {
				policy.adkim = value
			} else {
				policy.aspf = value
			}
		case "psd":
			if value != "n" && value != "y" && value != "u" {
				return dmarcPolicy{}, false
			}
			policy.psd = value
		}
	}
	return policy, true
}

func selectDMARCSubdomainPolicy(policy dmarcPolicy, authorDomain string) string {
	if authorDomain == policy.domain {
		return policy.p
	}
	if policy.sp != "" {
		return policy.sp
	}
	return policy.p
}

func oneLabelBelow(domain, parent string) string {
	if !strings.HasSuffix(domain, "."+parent) {
		return domain
	}
	prefix := strings.TrimSuffix(domain, "."+parent)
	labels := strings.Split(prefix, ".")
	return labels[len(labels)-1] + "." + parent
}

func isTemporaryDNSError(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && (dnsErr.IsTimeout || dnsErr.IsTemporary)
}
