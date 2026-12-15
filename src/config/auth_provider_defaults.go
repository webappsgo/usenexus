package config

import (
	"fmt"

	"gopkg.in/yaml.v3"
)

func applyExternalAuthProviderEnabledDefault(data []byte, settings *ExternalAuthConfig) error {
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return fmt.Errorf("parse merged authentication configuration: %w", err)
	}
	if len(document.Content) == 0 {
		return nil
	}
	server := yamlMapNode(document.Content[0], "server")
	auth := yamlMapNode(server, "auth")
	if auth == nil {
		return nil
	}

	apply := func(family string, providers []providerEnabledDefault) {
		familyNode := yamlMapNode(auth, family)
		providerNodes := yamlMapNode(familyNode, "providers")
		if providerNodes == nil || providerNodes.Kind != yaml.SequenceNode {
			return
		}
		for _, provider := range providers {
			for _, node := range providerNodes.Content {
				if node.Kind != yaml.MappingNode || yamlMapValue(node, "name") != provider.name {
					continue
				}
				enabled := yamlMapNode(node, "enabled")
				if enabled == nil || enabled.Tag == "!!null" {
					provider.setEnabled(true)
				}
				break
			}
		}
	}
	apply("oidc", oidcProviderEnabledDefaults(settings.OIDC.Providers))
	apply("ldap", ldapProviderEnabledDefaults(settings.LDAP.Providers))
	apply("saml", samlProviderEnabledDefaults(settings.SAML.Providers))
	return nil
}

type providerEnabledDefault struct {
	name       string
	setEnabled func(bool)
}

func oidcProviderEnabledDefaults(providers []OIDCProvider) []providerEnabledDefault {
	result := make([]providerEnabledDefault, 0, len(providers))
	for index := range providers {
		provider := &providers[index]
		result = append(result, providerEnabledDefault{name: provider.Name, setEnabled: func(enabled bool) { provider.Enabled = enabled }})
	}
	return result
}

func ldapProviderEnabledDefaults(providers []LDAPProvider) []providerEnabledDefault {
	result := make([]providerEnabledDefault, 0, len(providers))
	for index := range providers {
		provider := &providers[index]
		result = append(result, providerEnabledDefault{name: provider.Name, setEnabled: func(enabled bool) { provider.Enabled = enabled }})
	}
	return result
}

func samlProviderEnabledDefaults(providers []SAMLProvider) []providerEnabledDefault {
	result := make([]providerEnabledDefault, 0, len(providers))
	for index := range providers {
		provider := &providers[index]
		result = append(result, providerEnabledDefault{name: provider.Name, setEnabled: func(enabled bool) { provider.Enabled = enabled }})
	}
	return result
}
