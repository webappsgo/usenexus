//go:build !windows

package runtime

import (
	"os"
	"os/user"
	"strconv"
	"strings"
)

func effectiveIdentity() string {
	uid := strconv.Itoa(os.Geteuid())
	gid := strconv.Itoa(os.Getegid())
	account, err := user.LookupId(uid)
	if err == nil && strings.TrimSpace(account.Username) != "" {
		uid = account.Username
	}
	group, err := user.LookupGroupId(gid)
	if err == nil && strings.TrimSpace(group.Name) != "" {
		gid = group.Name
	}
	return uid + " " + gid
}
