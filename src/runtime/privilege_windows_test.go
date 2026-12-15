//go:build windows

package runtime

import (
	"testing"

	"golang.org/x/sys/windows"
)

func TestIsElevatedMatchesAdministratorTokenMembership(t *testing.T) {
	var administratorSID *windows.SID
	if err := windows.AllocateAndInitializeSid(
		&windows.SECURITY_NT_AUTHORITY,
		2,
		windows.SECURITY_BUILTIN_DOMAIN_RID,
		windows.DOMAIN_ALIAS_RID_ADMINS,
		0, 0, 0, 0, 0, 0,
		&administratorSID,
	); err != nil {
		t.Fatal(err)
	}
	defer windows.FreeSid(administratorSID)

	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &token); err != nil {
		t.Fatal(err)
	}
	defer token.Close()

	want, err := token.IsMember(administratorSID)
	if err != nil {
		t.Fatal(err)
	}
	if got := isElevated(); got != want {
		t.Fatalf("isElevated() = %t, Administrator SID membership = %t", got, want)
	}
}
