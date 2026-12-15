package store

import (
	"context"
	"errors"
	"testing"
)

func TestPeerControlMessageReviewLifecycle(t *testing.T) {
	ctx := context.Background()
	database := openPeerTestStore(t)
	peer, err := database.CreatePeer(ctx, Peer{Hostname: "control.example.test", Port: 563, Direction: "in", Wildmat: "comp.*", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	message := PeerControlMessage{MessageID: "<control@example.test>", PeerID: peer.ID, ControlType: "newgroup", ControlValue: " comp.test ", Article: "Control: newgroup comp.test\n"}
	created, duplicate, err := database.HoldPeerControlMessage(ctx, message)
	if err != nil || duplicate || created.ID == "" || created.Status != "pending" || created.ControlValue != "comp.test" {
		t.Fatalf("held control message = %+v, duplicate=%v, error=%v", created, duplicate, err)
	}
	repeated, duplicate, err := database.HoldPeerControlMessage(ctx, message)
	if err != nil || !duplicate || repeated.ID != created.ID {
		t.Fatalf("duplicate control message = %+v, duplicate=%v, error=%v", repeated, duplicate, err)
	}
	byMessageID, err := database.PeerControlMessageByMessageID(ctx, message.MessageID)
	if err != nil || byMessageID.ID != created.ID {
		t.Fatalf("message ID lookup = %+v, error=%v", byMessageID, err)
	}
	all, err := database.ListPeerControlMessages(ctx, "")
	if err != nil || len(all) != 1 || all[0].ID != created.ID {
		t.Fatalf("all control messages = %+v, error=%v", all, err)
	}
	pending, err := database.ListPeerControlMessages(ctx, "pending")
	if err != nil || len(pending) != 1 {
		t.Fatalf("pending control messages = %+v, error=%v", pending, err)
	}
	if err := database.ReviewPeerControlMessage(ctx, created.ID, "approved", "admin"); err != nil {
		t.Fatal(err)
	}
	reviewed, err := database.PeerControlMessageByID(ctx, created.ID)
	if err != nil || reviewed.Status != "approved" || reviewed.ReviewedBy != "admin" || reviewed.ReviewedAt.IsZero() {
		t.Fatalf("reviewed control message = %+v, error=%v", reviewed, err)
	}
	pending, err = database.ListPeerControlMessages(ctx, "pending")
	if err != nil || len(pending) != 0 {
		t.Fatalf("pending messages after review = %+v, error=%v", pending, err)
	}
	if err := database.ReviewPeerControlMessage(ctx, created.ID, "ignored", "admin"); !errors.Is(err, ErrPeerControlNotFound) {
		t.Fatalf("second review error = %v", err)
	}
	if _, err := database.PeerControlMessageByID(ctx, "missing"); !errors.Is(err, ErrPeerControlNotFound) {
		t.Fatalf("missing control lookup error = %v", err)
	}
}

func TestPeerControlMessageValidation(t *testing.T) {
	database := openPeerTestStore(t)
	for _, message := range []PeerControlMessage{
		{PeerID: "peer", ControlType: "newgroup"},
		{MessageID: "<missing-peer@example.test>", ControlType: "newgroup"},
		{MessageID: "<unknown@example.test>", PeerID: "peer", ControlType: "cancel"},
	} {
		if _, _, err := database.HoldPeerControlMessage(context.Background(), message); err == nil {
			t.Fatalf("invalid peer control message was accepted: %+v", message)
		}
	}
	for _, values := range [][3]string{{"", "approved", "admin"}, {"id", "pending", "admin"}, {"id", "approved", ""}} {
		if err := database.ReviewPeerControlMessage(context.Background(), values[0], values[1], values[2]); err == nil {
			t.Fatalf("invalid review was accepted: %q", values)
		}
	}
}
