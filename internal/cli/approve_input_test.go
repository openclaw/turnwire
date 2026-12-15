package cli

import (
	"crypto/sha256"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openclaw/turnwire/internal/approval"
	"github.com/openclaw/turnwire/internal/testutil"
)

func TestApprovalRequiresCompleteAffirmativeLine(t *testing.T) {
	root := testutil.PrivateTempDir(t)
	opts := options{configPath: filepath.Join(root, "config"), dataDir: filepath.Join(root, "data")}
	if err := runInit([]string{"--identity", "a"}, opts, io.Discard); err != nil {
		t.Fatal(err)
	}
	store, err := approval.Open(filepath.Join(opts.dataDir, "audit"), false)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	for i, tc := range []struct {
		input string
		grant bool
	}{
		{"yes" + strings.Repeat(" ", 13) + "no\n", false},
		{"yes" + strings.Repeat(" ", 13), true},
		{"yes" + strings.Repeat(" ", 13) + "\n", true},
		{" Y \r\n", true},
		{"yes please\n", false},
		{"", false},
	} {
		p := approval.Pending{MessageID: fmt.Sprint("m", i), Direction: "outbound", Source: "a", Destination: "b", Body: "review", ReasonCode: "review", CreatedAt: time.Now().UTC().Format(time.RFC3339Nano)}
		p.BodySHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte(p.Body)))
		if err := store.SavePending(p); err != nil {
			t.Fatal(err)
		}
		err := runApprove([]string{p.MessageID}, opts, strings.NewReader(tc.input), io.Discard)
		got, checkErr := store.IsApproved(p.Binding())
		if (err == nil) != tc.grant || got != tc.grant || checkErr != nil {
			t.Fatalf("input %q: saved=%v err=%v check=%v", tc.input, got, err, checkErr)
		}
	}
}
