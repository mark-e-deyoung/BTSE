package main

// This file is copied into a disposable exact BCE checkout by R21 CI.
import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"os"
	"testing"
	"time"
)

func TestR21Composed(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Second)
	defer cancel()
	target := os.Getenv("R21_TARGET")
	cached, more, err := fetchTorrentFilePage(ctx, &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{}}, os.Getenv("R21_BITMAGNET_URL")+"/graphql", target, 0, 20)
	if err != nil || len(cached) != 0 || more == nil || *more {
		t.Fatalf("native cached listing: rows=%d more=%v err=%v", len(cached), more, err)
	}
	c, err := newBTSEPreviewClient(os.Getenv("R21_BTSE_URL"), "fixture-authority-a")
	if err != nil {
		t.Fatal(err)
	}
	defer c.client.CloseIdleConnections()
	m, err := c.Manifest(ctx, target)
	if err != nil || len(m.Files) != 3 || m.ManifestSHA256 != os.Getenv("R21_MANIFEST_SHA256") {
		t.Fatalf("live manifest: %v", err)
	}
	rows, err := compareBTSEFiles(cached, m)
	if err != nil || len(rows) != 3 {
		t.Fatalf("reconciliation: %v", err)
	}
	for _, row := range rows {
		if row.State != "LIVE_ONLY" {
			t.Fatal("cached absence promoted to contradiction")
		}
	}
	q := BTSEPreviewRequest{RequestID: "r21-composed", Target: target, ManifestSHA256: m.ManifestSHA256,
		FileIndex: 1, Offset: 0, Length: 25, MaxPieceBytes: 16384, Epoch: 1}
	bad := q
	bad.MaxPieceBytes = 16383
	if _, err := c.Acquire(ctx, m, bad); err == nil {
		t.Fatal("insufficient closure admitted")
	}
	r, err := c.Acquire(ctx, m, q)
	if err != nil {
		t.Fatal(err)
	}
	data, err := c.ReadSample(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(data)
	if string(data) != "day,value\n1,10\n2,20\n3,15\n" || r.SHA256 != hex.EncodeToString(hash[:]) || r.PieceBytes != 16384 {
		t.Fatal("sample mismatch")
	}
	replay, err := c.Acquire(ctx, m, q)
	if err != nil || replay.SampleID != r.SampleID || replay.SHA256 != r.SHA256 {
		t.Fatal("replay mismatch")
	}
	t.Log("R21_GO_COMPOSE cached_rows=0 live_rows=3 verified_sample=25 closure=16384 budget_denied=true replay_same=true complete=false")
}
