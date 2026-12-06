// SPDX-License-Identifier: AGPL-3.0-only

// Package zine implements the local bbolt store, BACAP publisher, and async
// reader/syncer for pigeonhole-zine feeds over Katzenpost Pigeonhole.
package zine

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	bolt "go.etcd.io/bbolt"

	proto "github.com/katzenpost/pigeonhole_protocols/go/protocols/zine"
)

var (
	bucketIdentity    = []byte("identity")
	bucketFollows     = []byte("follows")
	bucketPosts       = []byte("posts")
	bucketAttachments = []byte("attachments")
	keyLocalIdentity  = []byte("self")

	ErrNoIdentity   = errors.New("zine: local identity not initialized (run 'pigeonhole-zine init')")
	ErrNotFound     = errors.New("zine: not found")
	ErrAlreadyExist = errors.New("zine: already exists")
)

// LocalIdentity persists the author's BACAP WriteCap, ReadCap, next box index,
// and latest published profile.
type LocalIdentity struct {
	FeedID       string              `cbor:"1,keyasint"`
	WriteCap     []byte              `cbor:"2,keyasint"`
	ReadCap      []byte              `cbor:"3,keyasint"`
	NextBoxIndex []byte              `cbor:"4,keyasint"`
	NextSeq      uint64              `cbor:"5,keyasint"`
	Profile      proto.ProfileRecord `cbor:"6,keyasint"`
}

// FollowRecord tracks a subscribed zine feed and its sync cursor.
type FollowRecord struct {
	FeedID       string               `cbor:"1,keyasint"`
	Alias        string               `cbor:"2,keyasint"`
	ReadCap      []byte               `cbor:"3,keyasint"`
	NextBoxIndex []byte               `cbor:"4,keyasint"`
	NextSeq      uint64               `cbor:"5,keyasint"`
	Profile      *proto.ProfileRecord `cbor:"6,keyasint,omitempty"`
	LastSyncedAt int64                `cbor:"7,keyasint"`
}

// StoredPost represents a cached post in the local bbolt archive so posts
// remain readable offline even after Pigeonhole replica TTL (~2 weeks).
type StoredPost struct {
	FeedID     string           `cbor:"1,keyasint"`
	AuthorName string           `cbor:"2,keyasint"`
	Seq        uint64           `cbor:"3,keyasint"`
	ReceivedAt int64            `cbor:"4,keyasint"`
	Post       proto.PostRecord `cbor:"5,keyasint"`
}

// Store wraps a local bbolt database (mode 0600) for identities, follows,
// cached posts, and deduplicated attachments.
type Store struct {
	db *bolt.DB
}

// OpenStore opens or creates a bbolt database at path with mode 0600.
func OpenStore(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("zine store mkdir: %w", err)
	}
	db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: 3 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("zine store open: %w", err)
	}
	err = db.Update(func(tx *bolt.Tx) error {
		for _, b := range [][]byte{bucketIdentity, bucketFollows, bucketPosts, bucketAttachments} {
			if _, err := tx.CreateBucketIfNotExists(b); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

// Close closes the underlying bbolt database.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *Store) SaveIdentity(id *LocalIdentity) error {
	raw, err := proto.MarshalCBOR(id)
	if err != nil {
		return err
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketIdentity).Put(keyLocalIdentity, raw)
	})
}

func (s *Store) LoadIdentity() (*LocalIdentity, error) {
	var id LocalIdentity
	err := s.db.View(func(tx *bolt.Tx) error {
		raw := tx.Bucket(bucketIdentity).Get(keyLocalIdentity)
		if raw == nil {
			return ErrNoIdentity
		}
		return proto.UnmarshalCBOR(raw, &id)
	})
	if err != nil {
		return nil, err
	}
	return &id, nil
}

func (s *Store) SaveFollow(f *FollowRecord) error {
	raw, err := proto.MarshalCBOR(f)
	if err != nil {
		return err
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketFollows).Put([]byte(f.FeedID), raw)
	})
}

func (s *Store) GetFollow(feedID string) (*FollowRecord, error) {
	var f FollowRecord
	err := s.db.View(func(tx *bolt.Tx) error {
		raw := tx.Bucket(bucketFollows).Get([]byte(feedID))
		if raw == nil {
			return ErrNotFound
		}
		return proto.UnmarshalCBOR(raw, &f)
	})
	if err != nil {
		return nil, err
	}
	return &f, nil
}

func (s *Store) DeleteFollow(feedID string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketFollows).Delete([]byte(feedID))
	})
}

func (s *Store) ListFollows() ([]FollowRecord, error) {
	var out []FollowRecord
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketFollows).ForEach(func(_, v []byte) error {
			var f FollowRecord
			if err := proto.UnmarshalCBOR(v, &f); err != nil {
				return err
			}
			out = append(out, f)
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].FeedID < out[j].FeedID
	})
	return out, nil
}

func postKey(feedID, postID string) []byte {
	return []byte(feedID + "/" + postID)
}

// SavePost stores a post and its attachments (deduplicated by SHA-256).
// StoredPost keeps attachment metadata while attachment binary blobs live in
// bucketAttachments for fast timeline queries.
func (s *Store) SavePost(sp *StoredPost) error {
	metaPost := *sp
	attsCopy := make([]proto.Attachment, len(sp.Post.Attachments))
	for i, a := range sp.Post.Attachments {
		attsCopy[i] = a
		attsCopy[i].Data = nil
	}
	metaPost.Post.Attachments = attsCopy

	postRaw, err := proto.MarshalCBOR(&metaPost)
	if err != nil {
		return err
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		ab := tx.Bucket(bucketAttachments)
		for _, a := range sp.Post.Attachments {
			if len(a.Data) == 0 {
				continue
			}
			key := []byte(hex.EncodeToString(a.SHA256[:]))
			if ab.Get(key) == nil {
				attRaw, err := proto.MarshalCBOR(&a)
				if err != nil {
					return err
				}
				if err := ab.Put(key, attRaw); err != nil {
					return err
				}
			}
		}
		return tx.Bucket(bucketPosts).Put(postKey(sp.FeedID, sp.Post.PostID), postRaw)
	})
}

// GetAttachment fetches a cached attachment blob by its 64-hex SHA-256 hash.
func (s *Store) GetAttachment(shaHex string) (*proto.Attachment, error) {
	var att proto.Attachment
	err := s.db.View(func(tx *bolt.Tx) error {
		raw := tx.Bucket(bucketAttachments).Get([]byte(shaHex))
		if raw == nil {
			return ErrNotFound
		}
		return proto.UnmarshalCBOR(raw, &att)
	})
	if err != nil {
		return nil, err
	}
	return &att, nil
}

// ListPosts returns cached posts sorted newest-first, optionally filtered by
// feedID and/or tag.
func (s *Store) ListPosts(feedID, tag string, limit int) ([]StoredPost, error) {
	var out []StoredPost
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketPosts).ForEach(func(_, v []byte) error {
			var sp StoredPost
			if err := proto.UnmarshalCBOR(v, &sp); err != nil {
				return err
			}
			if feedID != "" && sp.FeedID != feedID {
				return nil
			}
			if tag != "" {
				found := false
				for _, t := range sp.Post.Tags {
					if t == tag {
						found = true
						break
					}
				}
				if !found {
					return nil
				}
			}
			out = append(out, sp)
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Post.CreatedAt != out[j].Post.CreatedAt {
			return out[i].Post.CreatedAt > out[j].Post.CreatedAt
		}
		if out[i].ReceivedAt != out[j].ReceivedAt {
			return out[i].ReceivedAt > out[j].ReceivedAt
		}
		return out[i].Seq > out[j].Seq
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// Replies returns all cached cross-feed replies targeting feedID/postID, oldest-first.
func (s *Store) Replies(feedID, postID string) ([]StoredPost, error) {
	target := feedID + "/" + postID
	var out []StoredPost
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketPosts).ForEach(func(_, v []byte) error {
			var sp StoredPost
			if err := proto.UnmarshalCBOR(v, &sp); err != nil {
				return err
			}
			if sp.Post.ReplyTo == target {
				out = append(out, sp)
			}
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Post.CreatedAt != out[j].Post.CreatedAt {
			return out[i].Post.CreatedAt < out[j].Post.CreatedAt
		}
		return out[i].ReceivedAt < out[j].ReceivedAt
	})
	return out, nil
}
