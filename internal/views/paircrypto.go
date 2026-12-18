package views

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	stded25519 "crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"image"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"filippo.io/age"
	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	pgpecdh "github.com/ProtonMail/go-crypto/openpgp/ecdh"
	pgped25519 "github.com/ProtonMail/go-crypto/openpgp/ed25519"
	"github.com/ProtonMail/go-crypto/openpgp/eddsa"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	pgpx25519 "github.com/ProtonMail/go-crypto/openpgp/x25519"
	"github.com/gopasspw/gopass/pkg/pair"
	"github.com/skip2/go-qrcode"
	gossh "golang.org/x/crypto/ssh"

	"github.com/gopasspw/gopass-gui/internal/controller"
	"github.com/gopasspw/gopass-gui/internal/sanitize"
)

const (
	pairMaxGitConfigBytes = 256 * 1024
	pairQRImageSizePx     = 280
)

// pairEphemeralKeys holds freshly generated Mode A ephemeral mobile keys kept
// strictly in RAM. Call Zero immediately after sealing or on abort/lock/close.
type pairEphemeralKeys struct {
	ageRecipient string
	agePriv      []byte
	agePQ        bool

	pgpFP   string
	pgpPub  []byte
	pgpPriv []byte

	sshPub  string
	sshPriv []byte
}

// Zero overwrites all private key byte buffers in-place and releases references.
func (k *pairEphemeralKeys) Zero() {
	if k == nil {
		return
	}

	clear(k.agePriv)
	k.agePriv = nil
	clear(k.pgpPriv)
	k.pgpPriv = nil
	clear(k.sshPriv)
	k.sshPriv = nil
}

// SafeStr returns a redacted summary safe for debug logs and error messages.
func (k *pairEphemeralKeys) SafeStr() string {
	if k == nil {
		return "pairEphemeralKeys<nil>"
	}

	return fmt.Sprintf(
		"pairEphemeralKeys{ageRecipient:%q, hasAgePriv:%t, pgpFP:%q, hasPGPPriv:%t, hasSSHPriv:%t}",
		sanitize.Untrusted(k.ageRecipient),
		len(k.agePriv) > 0,
		sanitize.Untrusted(k.pgpFP),
		len(k.pgpPriv) > 0,
		len(k.sshPriv) > 0,
	)
}

// String implements fmt.Stringer without leaking private key material.
func (k *pairEphemeralKeys) String() string {
	return k.SafeStr()
}

// generateEphemeralPairKeys creates fresh, dedicated, revocable mobile keypairs
// strictly in RAM. Desktop primary private keys are NEVER read or exported.
// When usePQ is true (the default), a post-quantum MLKEM768-X25519 hybrid age
// identity is generated; when false, a classical X25519 age identity is
// generated to match legacy classical age store recipients.
func generateEphemeralPairKeys(
	deviceName string,
	usePQ bool,
	needPGP bool,
	wantSSH bool,
	nowFn func() time.Time,
) (*pairEphemeralKeys, error) {
	keys := &pairEphemeralKeys{agePQ: usePQ}
	if usePQ {
		ageID, err := age.GenerateHybridIdentity()
		if err != nil {
			return nil, fmt.Errorf("generate ephemeral post-quantum age identity: %w", err)
		}

		keys.ageRecipient = ageID.Recipient().String()
		keys.agePriv = []byte(ageID.String())
	} else {
		ageID, err := age.GenerateX25519Identity()
		if err != nil {
			return nil, fmt.Errorf("generate ephemeral age X25519 identity: %w", err)
		}

		keys.ageRecipient = ageID.Recipient().String()
		keys.agePriv = []byte(ageID.String())
	}

	if needPGP {
		fp, pub, priv, pgpErr := generateEphemeralPairOpenPGP(deviceName, nowFn)
		if pgpErr != nil {
			keys.Zero()

			return nil, pgpErr
		}

		keys.pgpFP = fp
		keys.pgpPub = pub
		keys.pgpPriv = priv
	}

	if wantSSH {
		sshPub, sshPriv, sshErr := generateEphemeralPairSSH(deviceName)
		if sshErr != nil {
			keys.Zero()

			return nil, sshErr
		}

		keys.sshPub = sshPub
		keys.sshPriv = sshPriv
	}

	return keys, nil
}

func generateEphemeralPairOpenPGP(deviceName string, nowFn func() time.Time) (string, []byte, []byte, error) {
	if nowFn == nil {
		nowFn = time.Now
	}

	comment := sanitizePairKeyComment(deviceName)
	cfg := &packet.Config{
		Algorithm:              packet.PubKeyAlgoEdDSA,
		Curve:                  packet.Curve25519,
		DefaultHash:            crypto.SHA256,
		DefaultCipher:          packet.CipherAES256,
		DefaultCompressionAlgo: packet.CompressionNone,
		Time:                   nowFn,
	}

	entity, err := openpgp.NewEntity("gopass mobile", comment, "gopass-mobile@local", cfg)
	if err != nil {
		return "", nil, nil, fmt.Errorf("generate ephemeral OpenPGP key: %w", err)
	}
	defer zeroPairOpenPGPEntity(entity)

	fp := strings.ToUpper(fmt.Sprintf("%x", entity.PrimaryKey.Fingerprint))

	var pubBuf bytes.Buffer
	pubW, err := armor.Encode(&pubBuf, openpgp.PublicKeyType, nil)
	if err != nil {
		return "", nil, nil, fmt.Errorf("armor ephemeral OpenPGP public key: %w", err)
	}

	if err := entity.Serialize(pubW); err != nil {
		_ = pubW.Close()

		return "", nil, nil, fmt.Errorf("serialize ephemeral OpenPGP public key: %w", err)
	}

	if err := pubW.Close(); err != nil {
		return "", nil, nil, fmt.Errorf("close ephemeral OpenPGP public key armor: %w", err)
	}

	var privBuf bytes.Buffer
	privW, err := armor.Encode(&privBuf, openpgp.PrivateKeyType, nil)
	if err != nil {
		return "", nil, nil, fmt.Errorf("armor ephemeral OpenPGP private key: %w", err)
	}

	if err := entity.SerializePrivateWithoutSigning(privW, cfg); err != nil {
		_ = privW.Close()
		clear(privBuf.Bytes())

		return "", nil, nil, fmt.Errorf("serialize ephemeral OpenPGP private key: %w", err)
	}

	if err := privW.Close(); err != nil {
		clear(privBuf.Bytes())

		return "", nil, nil, fmt.Errorf("close ephemeral OpenPGP private key armor: %w", err)
	}

	return fp, pubBuf.Bytes(), privBuf.Bytes(), nil
}

func zeroPairOpenPGPEntity(e *openpgp.Entity) {
	if e == nil {
		return
	}

	zeroPairOpenPGPPrivateKey(e.PrivateKey)
	for i := range e.Subkeys {
		zeroPairOpenPGPPrivateKey(e.Subkeys[i].PrivateKey)
	}
}

func zeroPairOpenPGPPrivateKey(pk *packet.PrivateKey) {
	if pk == nil || pk.PrivateKey == nil {
		return
	}

	switch k := pk.PrivateKey.(type) {
	case *pgpecdh.PrivateKey:
		clear(k.D)
	case *eddsa.PrivateKey:
		clear(k.D)
	case *pgpx25519.PrivateKey:
		clear(k.Secret)
	case *pgped25519.PrivateKey:
		clear(k.Key)
	}

	pk.PrivateKey = nil
}

func generateEphemeralPairSSH(deviceName string) (string, []byte, error) {
	pub, priv, err := stded25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", nil, fmt.Errorf("generate ephemeral Ed25519 SSH key: %w", err)
	}
	defer clear(priv)

	comment := "gopass-pair-" + sanitizePairKeyComment(deviceName)
	pemBlock, err := gossh.MarshalPrivateKey(priv, comment)
	if err != nil {
		return "", nil, fmt.Errorf("marshal ephemeral SSH private key: %w", err)
	}
	defer clear(pemBlock.Bytes)

	privPEM := pem.EncodeToMemory(pemBlock)
	if len(privPEM) == 0 {
		return "", nil, errors.New("encode ephemeral SSH private key PEM: empty output")
	}

	sshPub, err := gossh.NewPublicKey(pub)
	if err != nil {
		clear(privPEM)

		return "", nil, fmt.Errorf("derive SSH public key: %w", err)
	}

	pubLine := strings.TrimSpace(string(gossh.MarshalAuthorizedKey(sshPub))) + " " + comment

	return pubLine, privPEM, nil
}

func sanitizePairKeyComment(deviceName string) string {
	cleaned := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
			return -1
		}

		switch r {
		case '(', ')', '<', '>':
			return -1
		}

		return r
	}, strings.TrimSpace(deviceName))

	if cleaned == "" {
		return "device"
	}

	return cleaned
}

func sanitizePairDeviceName(raw string) (string, error) {
	cleaned := strings.TrimSpace(sanitize.Untrusted(raw))
	if err := pair.ValidateDeviceName(cleaned); err != nil {
		return "", err
	}

	return cleaned, nil
}

func normalizePairCryptoBackend(name string) string {
	norm := strings.ToLower(strings.TrimSpace(name))
	if norm == "gpgcli" {
		return "gpg"
	}

	return norm
}

func classifyRecipientInfos(recps []controller.RecipientInfo) (bool, bool) {
	var hasPQ, hasClassical bool
	for _, r := range recps {
		id := strings.TrimSpace(r.ID)
		if id == "" {
			continue
		}

		if pair.IsPostQuantumAgeRecipient(id) {
			hasPQ = true
		} else {
			hasClassical = true
		}
	}

	return hasPQ, hasClassical
}

// resolvePairViewAgeKeyMode inspects existing recipients on selected age mounts
// to choose a compatible Mode A age key type (post-quantum hybrid by default;
// classical X25519 only when all selected age mounts use legacy classical keys;
// fail closed when PQ and classical mounts are mixed in one pairing session).
func resolvePairViewAgeKeyMode(
	ctx context.Context,
	store controller.StoreClient,
	targets []pairSelectedMount,
) (bool, bool, error) {
	if store == nil {
		return true, false, nil
	}

	var pqMounts, classicalMounts []string
	for _, t := range targets {
		if t.cryptoBackend != "age" {
			continue
		}

		recps, err := store.Recipients(ctx, t.alias)
		if err != nil {
			return false, false, fmt.Errorf("inspect recipients for %s: %w", formatMountDisplayName(t.alias), err)
		}

		hasPQ, hasClassical := classifyRecipientInfos(recps)
		label := formatMountDisplayName(t.alias)
		if hasPQ && hasClassical {
			return false, false, fmt.Errorf(
				"mount %s mixes post-quantum and classical age recipients; migrate it with 'gopass recipients migrate-pqc'",
				label,
			)
		}

		if hasPQ {
			pqMounts = append(pqMounts, label)
		}

		if hasClassical {
			classicalMounts = append(classicalMounts, label)
		}
	}

	if len(pqMounts) > 0 && len(classicalMounts) > 0 {
		return false, false, fmt.Errorf(
			"selected age mounts mix post-quantum (%s) and classical (%s) recipients, which age cannot combine; pair them separately or migrate classical stores with 'gopass recipients migrate-pqc'",
			strings.Join(pqMounts, ", "),
			strings.Join(classicalMounts, ", "),
		)
	}

	if len(classicalMounts) > 0 {
		return false, true, nil
	}

	return true, false, nil
}

// validateModeBViewAgeCompatibility ensures the incoming Mode B device age key
// (post-quantum vs classical) is compatible with every selected age mount
// before confirmation or recipient mutation.
func validateModeBViewAgeCompatibility(
	ctx context.Context,
	store controller.StoreClient,
	targets []pairSelectedMount,
	reqAgeRecipient string,
) error {
	if store == nil {
		return nil
	}

	reqIsPQ := pair.IsPostQuantumAgeRecipient(reqAgeRecipient)
	for _, t := range targets {
		if t.cryptoBackend != "age" {
			continue
		}

		recps, err := store.Recipients(ctx, t.alias)
		if err != nil {
			return fmt.Errorf("inspect recipients for %s: %w", formatMountDisplayName(t.alias), err)
		}

		hasPQ, hasClassical := classifyRecipientInfos(recps)
		label := formatMountDisplayName(t.alias)
		if hasPQ && !reqIsPQ {
			return fmt.Errorf(
				"mount %s uses post-quantum age recipients (age1pq1...), but the pairing request provides a classical X25519 key; generate a post-quantum pairing request on the mobile device",
				label,
			)
		}

		if hasClassical && reqIsPQ {
			return fmt.Errorf(
				"mount %s uses classical age recipients, which cannot be mixed with the device's post-quantum key (age1pq1...); migrate this store with 'gopass recipients migrate-pqc' or generate a legacy X25519 pairing request on the mobile device",
				label,
			)
		}
	}

	return nil
}

func splitPairFramesAdaptive(sealed []byte) ([]string, bool, error) {
	frames, err := pair.SplitFrames(sealed, pair.DefaultMaxFrameChars)
	if err == nil {
		return frames, false, nil
	}

	if !errors.Is(err, pair.ErrTooManyFrames) {
		return nil, false, err
	}

	encodedLen := len(pair.EncodeBase45(sealed))
	needed := (encodedLen + pair.MaxFrames - 1) / pair.MaxFrames
	needed = ((needed + 2) / 3) * 3
	if needed < pair.DefaultMaxFrameChars {
		needed = pair.DefaultMaxFrameChars
	}

	if needed > pair.MaxFrameChars {
		return nil, false, err
	}

	frames, err = pair.SplitFrames(sealed, needed)

	return frames, true, err
}

func renderPairQRImage(frame string, sizePx int) (image.Image, error) {
	if sizePx <= 0 {
		sizePx = pairQRImageSizePx
	}

	qr, err := qrcode.New(frame, qrcode.Medium)
	if err != nil {
		return nil, fmt.Errorf("encode qr code: %w", err)
	}

	return qr.Image(sizePx), nil
}

func collectMountPinsForPair(ctx context.Context, store controller.StoreClient, alias string) map[string]string {
	if store == nil {
		return nil
	}

	statuses, err := store.RecipientPinStatuses(ctx, alias)
	if err != nil || len(statuses) == 0 {
		return nil
	}

	pins := make(map[string]string, len(statuses))
	for _, st := range statuses {
		if len(pins) >= pair.MaxPinsPerMount {
			break
		}

		rel := filepath.ToSlash(strings.TrimSpace(st.RelPath))
		pin := strings.TrimSpace(st.ActualPin)
		if rel == "" || pin == "" {
			continue
		}

		candidate := map[string]string{rel: pin}
		if pair.ValidateRecipientPins(candidate) != nil {
			continue
		}

		pins[rel] = pin
	}

	if len(pins) == 0 {
		return nil
	}

	return pins
}

// detectMountRemoteURL reads remote.origin.url from <storePath>/.git/config
// using a bounded non-symlink regular file read. Returns "" if absent or invalid.
func detectMountRemoteURL(storePath string) string {
	trimmed := strings.TrimSpace(storePath)
	if trimmed == "" {
		return ""
	}

	cfgPath := filepath.Join(trimmed, ".git", "config")
	fi, err := os.Lstat(cfgPath)
	if err != nil || !fi.Mode().IsRegular() {
		return ""
	}

	raw, err := readBoundedRegularFile(cfgPath, pairMaxGitConfigBytes)
	if err != nil {
		return ""
	}

	inOrigin := false
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}

		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section := strings.TrimSpace(line[1 : len(line)-1])
			inOrigin = strings.EqualFold(section, `remote "origin"`)

			continue
		}

		if !inOrigin {
			continue
		}

		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}

		if strings.EqualFold(strings.TrimSpace(k), "url") {
			candidate := strings.TrimSpace(v)
			if pair.ValidateRemoteURL(candidate) == nil {
				return candidate
			}

			return ""
		}
	}

	return ""
}
