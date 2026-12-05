package psiphon

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/prng"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/protocol"
)

func TestServerPreferenceHash(t *testing.T) {

	// Vectors computed independently (Python hmac/hashlib).
	salt1 := "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=" // bytes 0..31
	salt2 := "//////////////////////////////////////////8=" // 32 x 0xff
	tag := "q7MZ8eK1y3Yq0bJwV2nL9e5JcP3sXkQ2u5yWm0aBc1E="

	vectors := []struct {
		salt, tag, code string
	}{
		{salt1, "", "TE5M42"},
		{salt1, "tag", "Z5AAAA"},
		{salt1, tag, "P39H4F"},
		{salt2, "", "P85EG3"},
		{salt2, "tag", "CAATJ0"},
		{salt2, tag, "Q7VT6W"},
	}

	for _, v := range vectors {
		key, err := base64.StdEncoding.DecodeString(v.salt)
		if err != nil {
			t.Fatal(err)
		}
		code := ServerPreferenceHash(key, v.tag)
		if code != v.code {
			t.Errorf("ServerPreferenceHash(%q, %q) = %s, want %s", v.salt, v.tag, code, v.code)
		}
	}

	// The reusable hasher must give the same result across calls.
	key, _ := base64.StdEncoding.DecodeString(salt1)
	h := newServerPreferenceHasher(key)
	for _, v := range vectors[:3] {
		if code := h.hash([]byte(v.tag)); code != v.code {
			t.Errorf("hasher.hash(%q) = %s, want %s", v.tag, code, v.code)
		}
	}
}

func TestServerPreferenceHashSaltValidation(t *testing.T) {
	config, err := LoadConfig([]byte(`
    {
        "ClientPlatform" : "",
        "ClientVersion" : "0000000000000000",
        "SponsorId" : "0000000000000000",
        "PropagationChannelId" : "0",
        "DisableRemoteServerListFetcher" : true,
        "ServerPreferenceHashSalt" : "not base64!"
    }`))
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("", "psiphon-server-preference-salt-test")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	config.DataRootDirectory = dir
	err = config.Commit(false)
	if err == nil || !strings.Contains(err.Error(), "invalid ServerPreferenceHashSalt") {
		t.Fatalf("expected invalid salt error, got: %v", err)
	}
}

type serverPreferenceNoticeBuffer struct {
	mutex sync.Mutex
	buf   bytes.Buffer
}

func (b *serverPreferenceNoticeBuffer) Write(p []byte) (int, error) {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	return b.buf.Write(p)
}

// noticeData returns the JSON encoded data of each notice of the given type.
func (b *serverPreferenceNoticeBuffer) noticeData(t *testing.T, noticeType string) []string {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	var result []string
	for _, line := range strings.Split(b.buf.String(), "\n") {
		if line == "" {
			continue
		}
		var notice struct {
			NoticeType string          `json:"noticeType"`
			Data       json.RawMessage `json:"data"`
		}
		if err := json.Unmarshal([]byte(line), &notice); err != nil {
			t.Fatal(err)
		}
		if notice.NoticeType == noticeType {
			result = append(result, string(notice.Data))
		}
	}
	return result
}

func (b *serverPreferenceNoticeBuffer) reset() {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	b.buf.Reset()
}

func TestServerPreferenceIterator(t *testing.T) {

	noticeBuffer := &serverPreferenceNoticeBuffer{}
	if err := SetNoticeWriter(noticeBuffer); err != nil {
		t.Fatal(err)
	}
	defer ResetNoticeWriter()
	SetEmitDiagnosticNotices(true, false)

	dir, err := os.MkdirTemp("", "psiphon-server-preference-iterator-test")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)

	salt := "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
	key, _ := base64.StdEncoding.DecodeString(salt)

	serverEntryCount := 40
	ipAddress := func(i int) string { return fmt.Sprintf("127.0.0.%d", i+1) }
	tag := func(i int) string { return fmt.Sprintf("server-preference-test-tag-%d", i) }
	code := func(i int) string { return ServerPreferenceHash(key, tag(i)) }

	// Ensure no accidental collisions among the test tags or with the
	// unknown code.
	unknownCode := "ZZZZZZ"
	seenCodes := map[string]bool{unknownCode: true}
	for i := 0; i < serverEntryCount; i++ {
		if seenCodes[code(i)] {
			t.Fatalf("test code collision")
		}
		seenCodes[code(i)] = true
	}

	// Entry 7 is in both lists: avoided wins. Entries 3 and 7 have dial
	// parameters (move-to-front candidates); entry 5 is the affinity server.
	preferred := []int{20, 3, 7}
	avoided := []int{7, 8, 25}
	affinity := 5
	dialParams := []int{0, 1, 2, 3, 4, 6, 7, 9}

	makeConfig := func(preferredIdx, avoidedIdx []int, extraCodes ...string) *Config {
		preferredCodes := []string{}
		for _, i := range preferredIdx {
			preferredCodes = append(preferredCodes, code(i))
		}
		preferredCodes = append(preferredCodes, extraCodes...)
		avoidedCodes := []string{}
		for _, i := range avoidedIdx {
			avoidedCodes = append(avoidedCodes, code(i))
		}
		configJSON, _ := json.Marshal(map[string]interface{}{
			"ClientPlatform":             "",
			"ClientVersion":              "0000000000000000",
			"SponsorId":                  "0000000000000000",
			"PropagationChannelId":       "0",
			"DisableTactics":             true,
			"ServerPreferenceHashSalt":   salt,
			"PreferredServerEntryHashes": preferredCodes,
			"AvoidedServerEntryHashes":   avoidedCodes,
		})
		config, err := LoadConfig(configJSON)
		if err != nil {
			t.Fatal(err)
		}
		config.DataRootDirectory = dir
		if err := config.Commit(false); err != nil {
			t.Fatal(err)
		}
		return config
	}

	config := makeConfig(preferred, avoided, unknownCode)

	if err := OpenDataStore(config); err != nil {
		t.Fatal(err)
	}
	defer CloseDataStore()

	for i := 0; i < serverEntryCount; i++ {
		n := 16
		fields := make(protocol.ServerEntryFields)
		fields["ipAddress"] = ipAddress(i)
		fields["tag"] = tag(i)
		fields["sshPort"] = 2222
		fields["sshUsername"] = prng.HexString(n)
		fields["sshPassword"] = prng.HexString(n)
		fields["sshHostKey"] = prng.HexString(n)
		fields["capabilities"] = []string{"SSH", "ssh-api-requests"}
		fields["region"] = "US"
		fields["configurationVersion"] = 1
		fields.SetLocalSource(protocol.SERVER_ENTRY_SOURCE_EMBEDDED)
		fields.SetLocalTimestamp(
			common.TruncateTimestampToHour(common.GetCurrentTimestamp()))
		if err := StoreServerEntry(fields, true); err != nil {
			t.Fatal(err)
		}
	}
	for _, i := range dialParams {
		err := SetDialParameters(ipAddress(i), config.GetNetworkID(), &DialParameters{})
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := PromoteServerEntry(config, ipAddress(affinity)); err != nil {
		t.Fatal(err)
	}

	indexOf := make(map[string]int)
	for i := 0; i < serverEntryCount; i++ {
		indexOf[ipAddress(i)] = i
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	iterate := func(iterator *ServerEntryIterator) []int {
		var order []int
		for {
			serverEntry, _, err := iterator.Next(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if serverEntry == nil {
				break
			}
			order = append(order, indexOf[serverEntry.IpAddress])
		}
		if len(order) != serverEntryCount {
			t.Fatalf("unexpected iterated count: %d", len(order))
		}
		return order
	}

	isIn := func(i int, set []int) bool {
		for _, j := range set {
			if i == j {
				return true
			}
		}
		return false
	}

	checkAvoidedTail := func(order []int, avoidedIdx []int) {
		tail := order[len(order)-len(avoidedIdx):]
		for _, i := range tail {
			if !isIn(i, avoidedIdx) {
				t.Fatalf("unexpected tail: %v", tail)
			}
		}
	}

	// Initial round: pins (minus avoided 7) in order, then affinity, then
	// the move-to-front candidates (minus pinned/avoided), with avoided at
	// the very end.

	noticeBuffer.reset()
	applyServerAffinity, iterator, err := NewServerEntryIterator(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	if applyServerAffinity {
		t.Fatalf("unexpected applyServerAffinity with pins placed")
	}
	order := iterate(iterator)
	if order[0] != 20 || order[1] != 3 || order[2] != affinity {
		t.Fatalf("unexpected head: %v", order[:3])
	}
	for _, i := range order[3:9] {
		if !isIn(i, []int{0, 1, 2, 4, 6, 9}) {
			t.Fatalf("unexpected move-to-front: %v", order[3:9])
		}
	}
	checkAvoidedTail(order, avoided)

	statuses := noticeBuffer.noticeData(t, "ServerPreferenceStatus")
	expectedStatus := fmt.Sprintf(
		`{"avoidedFound":["%s","%s","%s"],"preferredFound":["%s","%s","%s"]}`,
		code(7), code(8), code(25), code(20), code(3), code(7))
	if len(statuses) != 1 || statuses[0] != expectedStatus {
		t.Fatalf("unexpected ServerPreferenceStatus: %v", statuses)
	}
	for _, line := range strings.Split(noticeBuffer.buf.String(), "\n") {
		if strings.Contains(line, "127.0.0.") || strings.Contains(line, "server-preference-test-tag") {
			t.Fatalf("notice leaks server identifier: %s", line)
		}
	}

	// Later rounds: pins are ordinary, avoided remain at the end, and no
	// additional status notice is emitted.

	noticeBuffer.reset()
	for round := 0; round < 5; round++ {
		if err := iterator.Reset(ctx); err != nil {
			t.Fatal(err)
		}
		checkAvoidedTail(iterate(iterator), avoided)
	}
	if len(noticeBuffer.noticeData(t, "ServerPreferenceStatus")) != 0 {
		t.Fatalf("unexpected ServerPreferenceStatus on Reset")
	}
	iterator.Close()

	// An avoided affinity server is not placed in the affinity slot. The
	// slot stays empty, so server affinity is not reported: the first
	// candidate is arbitrary and gets no affinity grace period.

	if err := PromoteServerEntry(config, ipAddress(8)); err != nil {
		t.Fatal(err)
	}
	config = makeConfig(nil, avoided)
	applyServerAffinity, iterator, err = NewServerEntryIterator(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	if applyServerAffinity {
		t.Fatalf("unexpected applyServerAffinity with avoided affinity server")
	}
	order = iterate(iterator)
	if isIn(order[0], avoided) {
		t.Fatalf("avoided affinity server placed first")
	}
	checkAvoidedTail(order, avoided)
	iterator.Close()

	// A non-avoided affinity server with no pins placed fills the slot and
	// server affinity is reported.

	if err := PromoteServerEntry(config, ipAddress(affinity)); err != nil {
		t.Fatal(err)
	}
	applyServerAffinity, iterator, err = NewServerEntryIterator(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	if !applyServerAffinity {
		t.Fatalf("expected applyServerAffinity")
	}
	order = iterate(iterator)
	if order[0] != affinity {
		t.Fatalf("unexpected affinity head: %v", order[0])
	}
	checkAvoidedTail(order, avoided)
	iterator.Close()
}

func TestServerPreferenceNotices(t *testing.T) {

	noticeBuffer := &serverPreferenceNoticeBuffer{}
	if err := SetNoticeWriter(noticeBuffer); err != nil {
		t.Fatal(err)
	}
	defer ResetNoticeWriter()
	SetEmitDiagnosticNotices(true, false)

	NoticeConnectedServerHash("K7MQ2X", "DE", "OSSH", []string{"OSSH", "TLS-OSSH"})
	NoticeServerPreferenceStatus(nil, nil)

	data := noticeBuffer.noticeData(t, "ConnectedServerHash")
	if len(data) != 1 || data[0] != `{"hash":"K7MQ2X","protocol":"OSSH","region":"DE","supportedProtocols":["OSSH","TLS-OSSH"]}` {
		t.Fatalf("unexpected ConnectedServerHash: %v", data)
	}
	data = noticeBuffer.noticeData(t, "ServerPreferenceStatus")
	if len(data) != 1 || data[0] != `{"avoidedFound":[],"preferredFound":[]}` {
		t.Fatalf("unexpected ServerPreferenceStatus: %v", data)
	}
}

func TestServerEntrySupportedProtocols(t *testing.T) {

	serverEntry := &protocol.ServerEntry{
		Capabilities: []string{"OSSH", "SSH", "handshake"},
	}
	got := serverEntrySupportedProtocols(serverEntry)
	if len(got) != 2 || got[0] != "SSH" || got[1] != "OSSH" {
		t.Fatalf("unexpected supported protocols: %v", got)
	}

	got = serverEntrySupportedProtocols(&protocol.ServerEntry{})
	if got == nil || len(got) != 0 {
		t.Fatalf("expected an empty, non-nil list: %v", got)
	}
}
