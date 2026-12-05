package psiphon

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"hash"

	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/errors"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/protocol"
)

// serverPreferenceHashAlphabet is the Crockford base32 alphabet.
const serverPreferenceHashAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// ServerPreferenceHashLength is the number of characters in a server code.
const ServerPreferenceHashLength = 6

// ServerPreferenceHash returns the 6-character server code for a server
// entry tag: the first 30 bits of HMAC-SHA256(key, tag), big-endian,
// encoded as Crockford base32, most significant 5 bits first.
//
// The code is the only server identifier that crosses the core/app
// boundary for the server preference feature; the tag, IP address and
// diagnostic ID never do.
func ServerPreferenceHash(key []byte, serverEntryTag string) string {
	return newServerPreferenceHasher(key).hash([]byte(serverEntryTag))
}

// serverPreferenceHasher reuses one HMAC instance across many tags.
type serverPreferenceHasher struct {
	mac hash.Hash
	sum []byte
}

func newServerPreferenceHasher(key []byte) *serverPreferenceHasher {
	return &serverPreferenceHasher{
		mac: hmac.New(sha256.New, key),
		sum: make([]byte, 0, sha256.Size),
	}
}

func (h *serverPreferenceHasher) hash(serverEntryTag []byte) string {
	h.mac.Reset()
	h.mac.Write(serverEntryTag)
	h.sum = h.mac.Sum(h.sum[:0])

	bits := uint32(h.sum[0])<<22 |
		uint32(h.sum[1])<<14 |
		uint32(h.sum[2])<<6 |
		uint32(h.sum[3])>>2

	var code [ServerPreferenceHashLength]byte
	for i := ServerPreferenceHashLength - 1; i >= 0; i-- {
		code[i] = serverPreferenceHashAlphabet[bits&0x1f]
		bits >>= 5
	}
	return string(code[:])
}

// serverPreferenceLists holds the resolved server preference codes for an
// iterator. preferred keeps list order; a code in avoided is removed from
// preferred (avoided wins).
type serverPreferenceLists struct {
	preferred      []string
	preferredIndex map[string]int
	avoided        map[string]struct{}
}

func newServerPreferenceLists(config *Config) *serverPreferenceLists {

	if config.serverPreferenceHashKey == nil ||
		(len(config.PreferredServerEntryHashes) == 0 &&
			len(config.AvoidedServerEntryHashes) == 0) {
		return nil
	}

	lists := &serverPreferenceLists{
		preferredIndex: make(map[string]int),
		avoided:        make(map[string]struct{}),
	}
	for _, code := range config.AvoidedServerEntryHashes {
		lists.avoided[code] = struct{}{}
	}
	for _, code := range config.PreferredServerEntryHashes {
		if _, ok := lists.avoided[code]; ok {
			continue
		}
		if _, ok := lists.preferredIndex[code]; ok {
			continue
		}
		lists.preferredIndex[code] = len(lists.preferred)
		lists.preferred = append(lists.preferred, code)
	}
	return lists
}

// resolveServerPreferences maps the configured server codes to server entry
// IDs by scanning the server entry tags bucket within the caller's read
// transaction. It returns the pinned IDs in pin order (initial round only),
// the avoided IDs, and a lookup of all returned IDs. Each returned ID exists
// in the server entry keys bucket. Avoided takes precedence over pinned.
//
// In the initial round, the codes that resolved to a stored server entry are
// recorded for the ServerPreferenceStatus notice.
func (iterator *ServerEntryIterator) resolveServerPreferences(
	ctx context.Context,
	tx *datastoreTx,
	isInitialRound bool) ([][]byte, [][]byte, map[string]struct{}, error) {

	if isInitialRound {
		iterator.preferredHashesFound = []string{}
		iterator.avoidedHashesFound = []string{}
	}

	prefs := iterator.serverPreferences
	if prefs == nil ||
		iterator.isPruneServerEntryIterator ||
		iterator.isTargetServerEntryIterator ||
		iterator.isTacticsServerEntryIterator {
		return nil, nil, nil, nil
	}

	// After the initial round, only avoids apply, so skip the scan when
	// there are none.
	if !isInitialRound && len(prefs.avoided) == 0 {
		return nil, nil, nil, nil
	}

	applyPinned := isInitialRound && len(prefs.preferred) > 0

	hasher := newServerPreferenceHasher(iterator.config.serverPreferenceHashKey)
	serverEntryKeys := tx.bucket(datastoreServerEntryKeysBucket)

	// matched maps server entry ID to its pin index, or -1 when avoided.
	matched := make(map[string]int)
	foundCodes := make(map[string]struct{})

	cursor := tx.bucket(datastoreServerEntryTagsBucket).cursor()
	for tag, record := cursor.first(); tag != nil; tag, record = cursor.next() {
		if ctx.Err() != nil {
			cursor.close()
			return nil, nil, nil, errors.Trace(ctx.Err())
		}

		code := hasher.hash(tag)
		_, isAvoided := prefs.avoided[code]
		pinIndex, isPreferred := prefs.preferredIndex[code]
		if !isAvoided && !isPreferred {
			continue
		}

		serverEntryID, _, err := getServerEntryTagRecord(record)
		if err != nil || len(serverEntryID) == 0 ||
			serverEntryKeys.get(serverEntryID) == nil {
			continue
		}

		foundCodes[code] = struct{}{}

		id := string(serverEntryID)
		if isAvoided {
			matched[id] = -1
		} else if applyPinned {
			existing, ok := matched[id]
			if !ok || (existing != -1 && pinIndex < existing) {
				matched[id] = pinIndex
			}
		}
	}
	cursor.close()

	if isInitialRound {
		iterator.preferredHashesFound = foundServerPreferenceHashes(
			iterator.config.PreferredServerEntryHashes, foundCodes)
		iterator.avoidedHashesFound = foundServerPreferenceHashes(
			iterator.config.AvoidedServerEntryHashes, foundCodes)
	}

	if len(matched) == 0 {
		return nil, nil, nil, nil
	}

	var pinnedByIndex [][][]byte
	if applyPinned {
		pinnedByIndex = make([][][]byte, len(prefs.preferred))
	}
	var avoided [][]byte
	excluded := make(map[string]struct{}, len(matched))
	for id, pinIndex := range matched {
		excluded[id] = struct{}{}
		if pinIndex == -1 {
			avoided = append(avoided, []byte(id))
		} else {
			pinnedByIndex[pinIndex] = append(pinnedByIndex[pinIndex], []byte(id))
		}
	}

	var pinned [][]byte
	for _, ids := range pinnedByIndex {
		pinned = append(pinned, ids...)
	}

	return pinned, avoided, excluded, nil
}

// foundServerPreferenceHashes returns, in order and without duplicates, the
// codes in requested that are in found. The result is never nil, so that it
// encodes as an empty JSON array.
func foundServerPreferenceHashes(
	requested []string, found map[string]struct{}) []string {

	result := []string{}
	seen := make(map[string]struct{})
	for _, code := range requested {
		if _, ok := found[code]; !ok {
			continue
		}
		if _, ok := seen[code]; ok {
			continue
		}
		seen[code] = struct{}{}
		result = append(result, code)
	}
	return result
}

// serverEntrySupportedProtocols lists the tunnel protocols the server entry
// has capabilities for, ignoring any protocol limits, so the app can tell
// which servers its own protocol settings rule out. The result is never nil.
func serverEntrySupportedProtocols(serverEntry *protocol.ServerEntry) []string {
	result := []string{}
	for _, tunnelProtocol := range protocol.SupportedTunnelProtocols {
		if common.Contains(protocol.DisabledTunnelProtocols, tunnelProtocol) {
			continue
		}
		if serverEntry.SupportsProtocol(tunnelProtocol) {
			result = append(result, tunnelProtocol)
		}
	}
	return result
}
