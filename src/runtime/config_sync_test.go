package runtime

import (
	"testing"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestSharedConfigDiffersDetectsChangesAndRemovals(t *testing.T) {
	baseline := store.ConfigSnapshot{Values: map[string]store.ConfigValue{
		"server.branding.title": {Key: "server.branding.title", Value: `"A"`, Revision: 3},
		"web.ui.theme":          {Key: "web.ui.theme", Value: `"dark"`, Revision: 1},
	}}
	if sharedConfigDiffers(map[string]string{"server.branding.title": `"A"`, "web.ui.theme": `"dark"`}, baseline) {
		t.Fatal("sharedConfigDiffers() returned true for an identical snapshot")
	}
	if !sharedConfigDiffers(map[string]string{"server.branding.title": `"B"`, "web.ui.theme": `"dark"`}, baseline) {
		t.Fatal("sharedConfigDiffers() missed a changed value")
	}
	if !sharedConfigDiffers(map[string]string{"server.branding.title": `"A"`}, baseline) {
		t.Fatal("sharedConfigDiffers() missed a removed value")
	}
	if !sharedConfigDiffers(map[string]string{"server.branding.title": `"A"`, "web.ui.theme": `"dark"`, "app.feature": `true`}, baseline) {
		t.Fatal("sharedConfigDiffers() missed an added value")
	}
}

func TestConfigSnapshotValuesCopiesDatabaseValues(t *testing.T) {
	snapshot := store.ConfigSnapshot{Values: map[string]store.ConfigValue{
		"server.branding.title": {Key: "server.branding.title", Value: `"usenexus"`, Revision: 2},
	}}
	values := configSnapshotValues(snapshot)
	if values["server.branding.title"] != `"usenexus"` {
		t.Fatalf("configSnapshotValues() = %#v", values)
	}
	values["server.branding.title"] = "changed"
	if snapshot.Values["server.branding.title"].Value != `"usenexus"` {
		t.Fatal("configSnapshotValues() aliases the database snapshot")
	}
}

func TestApplyMissingAssetTombstonesDistinguishesDeletedAssets(t *testing.T) {
	baseline := store.ConfigSnapshot{Values: map[string]store.ConfigValue{
		"assets.logo.svg": {Key: "assets.logo.svg", Value: `{"content":"aGVsbG8="}`, Revision: 4},
		"assets.old.png":  {Key: "assets.old.png", Value: `{"deleted":true}`, Revision: 5},
	}}
	current := applyMissingAssetTombstones(map[string]string{}, baseline)
	if !config.IsAssetTombstone(current["assets.logo.svg"]) {
		t.Fatalf("missing live asset was not converted to a tombstone: %#v", current)
	}
	if !config.IsAssetTombstone(current["assets.old.png"]) {
		t.Fatalf("existing tombstone was not retained: %#v", current)
	}
}
