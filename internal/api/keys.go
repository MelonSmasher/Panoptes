package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/indexer"
)

const (
	// keyPrefix makes a key easy to recognize, also for tools that look for leaked ones.
	keyPrefix = "panoptes_lookup_"

	defaultPerMinute = 6000
	maxPerMinute     = 1_000_000
	maxKeySpaces     = 100
)

// lookupKey is a key that a program has shown.
type lookupKey struct {
	orgID, id string
	perMinute int
	spaces    []indexer.Ref // the default one first
	// limited says that there are other address spaces, which the key mustn't tell anything about.
	limited bool
	// services and vulns are whether it gets to see open ports, and vulnerabilities.
	services, vulns bool
}

// lookupGroups are what a key can get to see on top of who has an address, and what the database
// calls them.
var lookupGroups = map[apiv1.LookupGroup]string{
	apiv1.LookupGroup_LOOKUP_GROUP_SERVICES: "services", apiv1.LookupGroup_LOOKUP_GROUP_VULNERABILITIES: "vulns",
}

// groupsOf turns the database's names into groups.
func groupsOf(names []string) []apiv1.LookupGroup {
	var out []apiv1.LookupGroup
	for g, name := range lookupGroups {
		if slices.Contains(names, name) {
			out = append(out, g)
		}
	}
	slices.Sort(out)
	return out
}

func newSecret(prefix string) string {
	random := make([]byte, 32)
	_, _ = rand.Read(random) // never fails
	return prefix + base64.RawURLEncoding.EncodeToString(random)
}

func hashSecret(secret string) []byte {
	sum := sha256.Sum256([]byte(secret))
	return sum[:]
}

var errNoKey = errors.New("this takes a lookup key")

// lookupKey finds the key in an Authorization header. The error is errNoKey if there's none
// that works.
func (s *Server) lookupKey(ctx context.Context, authorization string) (lookupKey, error) {
	scheme, secret, _ := strings.Cut(authorization, " ")
	secret = strings.TrimSpace(secret)
	if !strings.EqualFold(scheme, "Bearer") || !strings.HasPrefix(secret, keyPrefix) {
		return lookupKey{}, errNoKey
	}
	var k lookupKey
	var used *time.Time
	rows, err := s.pool.Query(ctx, `
		SELECT k.org_id, k.key_id, k.per_minute, k.last_used_at, 'services' = ANY (k.groups), 'vulns' = ANY (k.groups), s.address_space_id, a.name,
			EXISTS (SELECT 1 FROM address_spaces o WHERE o.org_id = k.org_id
				AND NOT EXISTS (SELECT 1 FROM lookup_key_spaces h WHERE h.org_id = k.org_id AND h.key_id = k.key_id AND h.address_space_id = o.address_space_id))
		FROM lookup_keys k JOIN lookup_key_spaces s USING (org_id, key_id) JOIN address_spaces a USING (org_id, address_space_id)
		WHERE k.secret_hash = $1 AND k.kind = 'lookup' AND k.revoked_at IS NULL ORDER BY s.position`, hashSecret(secret))
	if err != nil {
		return k, fmt.Errorf("looking up a key: %w", err)
	}
	var space indexer.Ref
	if _, err := pgx.ForEachRow(rows, []any{&k.orgID, &k.id, &k.perMinute, &used, &k.services, &k.vulns, &space.ID, &space.Name, &k.limited}, func() error {
		k.spaces = append(k.spaces, space)
		return nil
	}); err != nil {
		return k, fmt.Errorf("looking up a key: %w", err)
	}
	if len(k.spaces) == 0 {
		return k, errNoKey
	}
	if now := s.now(); used == nil || now.Sub(*used) > touchEvery {
		if _, err := s.pool.Exec(ctx, `UPDATE lookup_keys SET last_used_at = $3 WHERE org_id = $1 AND key_id = $2`, k.orgID, k.id, now); err != nil {
			if ctx.Err() != nil {
				return k, fmt.Errorf("marking a key as used: %w", err)
			}
			s.cantTouch(ctx, "a lookup key", err)
		}
	}
	return k, nil
}

type lookupKeyService struct{ *Server }

// ListLookupKeys implements the service.
func (s lookupKeyService) ListLookupKeys(ctx context.Context, _ *connect.Request[apiv1.ListLookupKeysRequest]) (*connect.Response[apiv1.ListLookupKeysResponse], error) {
	rows, err := s.pool.Query(ctx, `
		SELECT k.key_id, k.name, k.per_minute, k.created_at, k.last_used_at, k.revoked_at, k.groups, (k.paused_hash IS NOT NULL OR k.admin_hash IS NOT NULL), s.address_space_id, a.name
		FROM lookup_keys k JOIN lookup_key_spaces s USING (org_id, key_id) JOIN address_spaces a USING (org_id, address_space_id)
		WHERE k.org_id = $1 AND k.kind = 'lookup' ORDER BY k.revoked_at IS NOT NULL, k.created_at DESC, k.key_id, s.position`, caller(ctx).orgID)
	if err != nil {
		return nil, fmt.Errorf("listing lookup keys: %w", err)
	}
	resp := &apiv1.ListLookupKeysResponse{}
	var id, name, spaceID, space string
	var perMinute uint32
	var created time.Time
	var used, revoked *time.Time
	var groups []string
	var paused bool
	if _, err := pgx.ForEachRow(rows, []any{&id, &name, &perMinute, &created, &used, &revoked, &groups, &paused, &spaceID, &space}, func() error {
		n := len(resp.Keys)
		if n == 0 || resp.Keys[n-1].GetKeyId() != id {
			resp.Keys = append(resp.Keys, &apiv1.LookupKey{
				KeyId: id, Name: name, PerMinute: perMinute, CreatedAt: timestamp(&created), LastUsedAt: timestamp(used), RevokedAt: timestamp(revoked),
				Groups: groupsOf(groups), Paused: paused,
			})
			n++
		}
		k := resp.Keys[n-1]
		k.AddressSpaces = append(k.AddressSpaces, &apiv1.Named{Id: spaceID, Name: space})
		return nil
	}); err != nil {
		return nil, fmt.Errorf("listing lookup keys: %w", err)
	}
	return connect.NewResponse(resp), nil
}

// CreateLookupKey implements the service.
func (s lookupKeyService) CreateLookupKey(ctx context.Context, req *connect.Request[apiv1.CreateLookupKeyRequest]) (*connect.Response[apiv1.CreateLookupKeyResponse], error) {
	r, who := req.Msg, caller(ctx)
	name, spaces, perMinute := strings.TrimSpace(r.GetName()), r.GetAddressSpaceIds(), r.GetPerMinute()
	if perMinute == 0 {
		perMinute = defaultPerMinute
	}
	switch {
	case !printable(name, 100):
		return nil, refuse(connect.CodeInvalidArgument, "a key needs a name, of up to 100 characters")
	case len(spaces) == 0 || len(spaces) > maxKeySpaces:
		return nil, refuse(connect.CodeInvalidArgument, "a key is for 1 to %d address spaces", maxKeySpaces)
	case len(slices.Compact(slices.Sorted(slices.Values(spaces)))) != len(spaces):
		return nil, refuse(connect.CodeInvalidArgument, "an address space is there twice")
	case perMinute > maxPerMinute:
		return nil, refuse(connect.CodeInvalidArgument, "a key can look up at most %d addresses in a minute", maxPerMinute)
	}
	groups := []string{}
	for _, g := range r.GetGroups() {
		name, ok := lookupGroups[g]
		if !ok || slices.Contains(groups, name) {
			return nil, refuse(connect.CodeInvalidArgument, "a group is unknown, or there twice")
		}
		groups = append(groups, name)
	}
	secret, now := newSecret(keyPrefix), s.now()
	key := &apiv1.LookupKey{KeyId: db.NewID(), Name: name, PerMinute: perMinute, CreatedAt: timestamp(&now), Groups: groupsOf(groups)}
	err := s.write(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			INSERT INTO lookup_keys (org_id, key_id, name, secret_hash, per_minute, created_by, created_at, groups) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
			who.orgID, key.GetKeyId(), name, hashSecret(secret), perMinute, who.id, now, groups); err != nil {
			return fmt.Errorf("creating a lookup key: %w", err)
		}
		// Only those that are this organization's own.
		rows, err := tx.Query(ctx, `
			WITH added AS (
				INSERT INTO lookup_key_spaces (org_id, key_id, address_space_id, position)
				SELECT a.org_id, $2, a.address_space_id, s.n - 1
				FROM unnest($3::text[]) WITH ORDINALITY s (id, n) JOIN address_spaces a ON a.org_id = $1 AND a.address_space_id = s.id
				RETURNING org_id, address_space_id, position)
			SELECT a.address_space_id, a.name FROM added JOIN address_spaces a USING (org_id, address_space_id) ORDER BY position`,
			who.orgID, key.GetKeyId(), spaces)
		if err != nil {
			return fmt.Errorf("creating a lookup key: %w", err)
		}
		var id, space string
		if _, err := pgx.ForEachRow(rows, []any{&id, &space}, func() error {
			key.AddressSpaces = append(key.AddressSpaces, &apiv1.Named{Id: id, Name: space})
			return nil
		}); err != nil {
			return fmt.Errorf("creating a lookup key: %w", err)
		}
		if len(key.GetAddressSpaces()) != len(spaces) {
			return refuse(connect.CodeNotFound, "one of the address spaces doesn't exist")
		}
		return s.record(ctx, tx, logged{"lookup_key.created", key.GetKeyId(), name, compare(nil, keyFacts(key))})
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "created a lookup key", "key", key.GetKeyId(), "by", who.id)
	return connect.NewResponse(&apiv1.CreateLookupKeyResponse{Key: key, Secret: secret}), nil
}

// RevokeLookupKey implements the service.
func (s lookupKeyService) RevokeLookupKey(ctx context.Context, req *connect.Request[apiv1.RevokeLookupKeyRequest]) (*connect.Response[apiv1.RevokeLookupKeyResponse], error) {
	who, id := caller(ctx), req.Msg.GetKeyId()
	err := s.write(ctx, func(tx pgx.Tx) error {
		var name string
		var before bool
		err := tx.QueryRow(ctx, `
			WITH k AS (SELECT revoked_at IS NOT NULL AS before FROM lookup_keys WHERE org_id = $1 AND key_id = $2 AND kind = 'lookup' FOR UPDATE)
			UPDATE lookup_keys SET revoked_at = coalesce(revoked_at, $3) FROM k WHERE org_id = $1 AND key_id = $2 RETURNING name, before`, who.orgID, id, s.now()).Scan(&name, &before)
		if errors.Is(err, pgx.ErrNoRows) {
			return refuse(connect.CodeNotFound, "there's no such lookup key")
		}
		if err != nil {
			return fmt.Errorf("revoking a lookup key: %w", err)
		}
		if before {
			leaveOut(ctx)
			return nil
		}
		return s.record(ctx, tx, logged{"lookup_key.revoked", id, name, nil})
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "revoked a lookup key", "key", id, "by", who.id)
	return connect.NewResponse(&apiv1.RevokeLookupKeyResponse{}), nil
}
