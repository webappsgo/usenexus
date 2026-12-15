package terminal

import "testing"

func TestCalculateModeUsesResponsiveBreakpoints(t *testing.T) {
	cases := []struct {
		cols, rows int
		want       SizeMode
	}{
		{39, 24, SizeModeMicro},
		{40, 10, SizeModeMinimal},
		{60, 16, SizeModeCompact},
		{80, 24, SizeModeStandard},
		{120, 40, SizeModeWide},
		{200, 60, SizeModeUltrawide},
		{400, 80, SizeModeMassive},
	}
	for _, testCase := range cases {
		if got := ModeForSize(testCase.cols, testCase.rows); got != testCase.want {
			t.Errorf("ModeForSize(%d, %d) = %d, want %d", testCase.cols, testCase.rows, got, testCase.want)
		}
	}
}

func TestModeFeaturesAndColumnLimits(t *testing.T) {
	if !SizeModeWide.ShowSidebar() || !SizeModeStandard.ShowASCIIArt() || !SizeModeCompact.ShowBorders() || !SizeModeMinimal.ShowIcons() {
		t.Fatal("size mode feature thresholds do not match the specification")
	}
	if got := SizeModeMicro.MaxTableColumns(); got != 2 {
		t.Fatalf("micro table columns = %d, want 2", got)
	}
	if got := SizeModeStandard.MaxTableColumns(); got != 6 {
		t.Fatalf("standard table columns = %d, want 6", got)
	}
}
