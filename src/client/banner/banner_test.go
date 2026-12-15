package banner

import "testing"

func TestBuildInteractiveClientBanner(t *testing.T) {
	banner := Build("usenexus-cli", "1.2.3", "https://news.example.test", "", nil, nil, nil)
	if banner.Micro != "usenexus-cli https://news.example.test" {
		t.Fatalf("small layout = %q", banner.Micro)
	}
	if len(banner.Groups) != 2 || len(banner.Groups[0]) != 1 || len(banner.Groups[1]) != 1 {
		t.Fatalf("unexpected banner groups: %#v", banner.Groups)
	}
	if banner.Groups[0][0].Plain != "usenexus-cli · 1.2.3" || banner.Groups[1][0].Plain != "Server: https://news.example.test" {
		t.Fatalf("unexpected banner lines: %#v", banner.Groups)
	}
}

func TestBuildHonorsDisabledEmojiOutput(t *testing.T) {
	disabled := false
	banner := Build("usenexus-cli", "1.2.3", "https://news.example.test", "", &disabled, nil, nil)
	if banner.ConfiguredEmoji == nil || *banner.ConfiguredEmoji {
		t.Fatal("output.emoji false was not passed to the shared renderer")
	}
}
