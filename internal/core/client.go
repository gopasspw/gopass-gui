// Package core adapts github.com/gopasspw/gopass/pkg/gopass/api and
// github.com/gopasspw/gopass/pkg/clipboard to the pure-Go interfaces defined
// in internal/controller.
package core

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/gopasspw/gopass/pkg/gopass"
	"github.com/gopasspw/gopass/pkg/gopass/api"

	"github.com/gopasspw/gopass-gui/internal/controller"
	"github.com/gopasspw/gopass-gui/internal/sanitize"
)

// Compile-time check that *Client satisfies controller.StoreClient.
var _ controller.StoreClient = (*Client)(nil)

type clientConfig struct {
	callbacks           api.HostCallbacks
	requireKeyProviders bool
	cloneDepth          int
	autoLockMin         int
	trayEnabled         bool
	stager              PassphraseStager
}

// PassphraseStager stages and clears a one-shot passphrase for inline lock
// screen unlock handoff. CallbackDispatcher implements this interface.
type PassphraseStager interface {
	StagePassphrase(passphrase []byte)
	ClearStagedPassphrase()
}

// WithPassphraseStager attaches a PassphraseStager (typically *CallbackDispatcher)
// so Lock clears any staged passphrase and Unlock can forward a one-shot
// passphrase until pkg/gopass/api exposes native Unlock.
func WithPassphraseStager(stager PassphraseStager) Option {
	return func(c *clientConfig) {
		c.stager = stager
	}
}

// Option configures a live core Client.
type Option func(*clientConfig)

// WithHostCallbacks configures interactive security, credential, and key
// custody callbacks for the underlying *api.Gopass instance. Every nil field
// inside cb fails closed.
func WithHostCallbacks(cb api.HostCallbacks) Option {
	return func(c *clientConfig) {
		c.callbacks = cb
	}
}

// WithRequireKeyProviders enforces that external AgeIdentityProvider and
// OpenPGPKeyProvider custody seams fail closed whenever nil.
func WithRequireKeyProviders(require bool) Option {
	return func(c *clientConfig) {
		c.requireKeyProviders = require
	}
}

// WithCloneDepth configures shallow clone/fetch depth for gogit operations.
func WithCloneDepth(depth int) Option {
	return func(c *clientConfig) {
		if depth < 0 {
			depth = 0
		}

		c.cloneDepth = depth
	}
}

// WithAutoLockMinutes configures the user-only idle auto-lock timeout reported
// in EffectivePolicy.
func WithAutoLockMinutes(minutes int) Option {
	return func(c *clientConfig) {
		if minutes < 0 {
			minutes = 0
		}

		c.autoLockMin = minutes
	}
}

// WithTrayEnabled configures the user-only opt-in system tray flag reported in
// EffectivePolicy.
func WithTrayEnabled(enabled bool) Option {
	return func(c *clientConfig) {
		c.trayEnabled = enabled
	}
}

// Client wraps *api.Gopass and implements controller.StoreClient with
// fail-closed defaults for any nil HostCallbacks.
type Client struct {
	gp          *api.Gopass
	autoLockMin int
	trayEnabled bool
	stager      PassphraseStager
}

// NewClient initializes a live *api.Gopass store via api.NewWithOptions.
// Even when no WithHostCallbacks option is supplied, an empty api.HostCallbacks
// is registered so every nil security or passphrase callback fails closed.
func NewClient(ctx context.Context, opts ...Option) (*Client, error) {
	cfg := clientConfig{
		autoLockMin: controller.DefaultAutoLockMin,
	}

	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	apiOpts := []api.Option{
		api.WithHostCallbacks(cfg.callbacks),
	}

	if cfg.requireKeyProviders {
		apiOpts = append(apiOpts, api.WithRequireKeyProviders(true))
	}

	if cfg.cloneDepth > 0 {
		apiOpts = append(apiOpts, api.WithCloneDepth(cfg.cloneDepth))
	}

	gp, err := api.NewWithOptions(ctx, apiOpts...)
	if err != nil {
		if errors.Is(err, api.ErrNotInitialized) {
			return nil, fmt.Errorf("%w: %w", controller.ErrNotInitialized, err)
		}

		return nil, fmt.Errorf("initialize gopass store: %w", err)
	}

	return &Client{
		gp:          gp,
		autoLockMin: cfg.autoLockMin,
		trayEnabled: cfg.trayEnabled,
		stager:      cfg.stager,
	}, nil
}

// NewClientFromGopass wraps an existing *api.Gopass instance as a Client.
func NewClientFromGopass(gp *api.Gopass, opts ...Option) (*Client, error) {
	if gp == nil {
		return nil, errors.New("gopass api instance must not be nil")
	}

	cfg := clientConfig{
		autoLockMin: controller.DefaultAutoLockMin,
	}

	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	return &Client{
		gp:          gp,
		autoLockMin: cfg.autoLockMin,
		trayEnabled: cfg.trayEnabled,
		stager:      cfg.stager,
	}, nil
}

// rawSecretBytes adapts raw plaintext bytes to gopass.Byter without ever
// exposing secret content in formatting or debug logs.
type rawSecretBytes []byte

func (r rawSecretBytes) Bytes() []byte   { return r }
func (r rawSecretBytes) SafeStr() string { return "(elided)" }
func (r rawSecretBytes) String() string  { return "(elided)" }

// EffectivePolicy resolves the monotonic effective security policy for a secret
// path or mount alias ("" or controller.RootMountFilter selects the root store).
func (c *Client) EffectivePolicy(ctx context.Context, pathOrMount string) (controller.EffectivePolicy, error) {
	mount, err := c.resolveMount(ctx, pathOrMount)
	if err != nil {
		return controller.EffectivePolicy{}, err
	}

	pol, err := c.gp.EffectivePolicy(ctx, mount)
	if err != nil {
		return controller.EffectivePolicy{}, fmt.Errorf("effective policy for %q: %w", sanitize.Untrusted(mount), err)
	}

	return controller.EffectivePolicy{
		ReadOnly:        pol.ReadOnly,
		SafeContent:     pol.SafeContent,
		HiddenKeys:      slices.Clone(pol.HiddenKeys),
		ClipTimeoutSec:  pol.ClipTimeout,
		AutoLockMin:     c.autoLockMin,
		TrayEnabled:     c.trayEnabled,
		GenerateLength:  pol.GenerateLength,
		GenerateSymbols: pol.GenerateSymbols,
		GenerateStrict:  pol.GenerateStrict,
		XKCDLength:      pol.XKCDLength,
	}, nil
}

// Lock clears cached credentials across underlying crypto backends and external
// key providers.
func (c *Client) Lock() error {
	if c.stager != nil {
		c.stager.ClearStagedPassphrase()
	}

	if err := c.gp.Lock(); err != nil {
		return fmt.Errorf("lock store: %w", err)
	}

	return nil
}

// Close shuts down background store queues, clears cached credentials, and
// releases resources.
func (c *Client) Close(ctx context.Context) error {
	if err := c.gp.Close(ctx); err != nil {
		return fmt.Errorf("close store: %w", err)
	}

	return nil
}

// Mounts returns metadata for the root store and all configured submounts.
func (c *Client) Mounts(ctx context.Context) ([]controller.MountInfo, error) {
	raw, err := c.gp.Mounts(ctx)
	if err != nil {
		return nil, fmt.Errorf("list mounts: %w", err)
	}

	out := make([]controller.MountInfo, 0, len(raw))
	for _, m := range raw {
		out = append(out, controller.MountInfo{
			Alias:         m.Alias,
			Path:          m.Path,
			CryptoBackend: m.Crypto,
			Storage:       m.Storage,
			ReadOnly:      m.ReadOnly,
		})
	}

	return out, nil
}

// List returns all secret paths across the root store and loaded mounts.
func (c *Client) List(ctx context.Context) ([]string, error) {
	paths, err := c.gp.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("list secrets: %w", err)
	}

	return paths, nil
}

// Exists reports whether the named secret exists without decrypting it.
func (c *Client) Exists(ctx context.Context, name string) bool {
	return c.gp.Exists(ctx, name)
}

// Get decrypts and converts the named secret (at revision, or latest when empty)
// into a controller.SecretView.
func (c *Client) Get(ctx context.Context, name, revision string) (*controller.SecretView, error) {
	rev := revision
	if rev == "" {
		rev = "latest"
	}

	sec, err := c.gp.Get(ctx, name, rev)
	if err != nil {
		mount, _ := c.resolveMount(ctx, name)

		return nil, mapStoreError(mount, err)
	}

	mount, _ := c.resolveMount(ctx, name)

	return secretToView(name, mount, revision, sec), nil
}

// RawGet returns the raw decrypted plaintext bytes for the latest revision of name.
func (c *Client) RawGet(ctx context.Context, name string) ([]byte, error) {
	raw, err := c.gp.RawGet(ctx, name, "latest")
	if err != nil {
		mount, _ := c.resolveMount(ctx, name)

		return nil, mapStoreError(mount, err)
	}

	return raw, nil
}

// ListRevisions returns VCS revision metadata for the named secret, newest first.
func (c *Client) ListRevisions(ctx context.Context, name string) ([]controller.RevisionInfo, error) {
	revs, err := c.gp.ListRevisions(ctx, name)
	if err != nil {
		return nil, fmt.Errorf("list revisions: %w", err)
	}

	out := make([]controller.RevisionInfo, 0, len(revs))
	for _, r := range revs {
		out = append(out, controller.RevisionInfo{
			Hash:    r.Hash,
			Author:  formatRevisionAuthor(r.AuthorName, r.AuthorEmail),
			Date:    r.Date,
			Subject: r.Subject,
		})
	}

	return out, nil
}

// OTPCode computes the current TOTP or HOTP code for the named secret.
func (c *Client) OTPCode(ctx context.Context, name string) (*controller.OTPCode, error) {
	code, err := c.gp.OTPCode(ctx, name)
	if err != nil {
		return nil, fmt.Errorf("compute otp: %w", err)
	}

	out := &controller.OTPCode{
		Code:   code.Code,
		Period: code.Period,
	}

	if code.ExpiresAt != nil {
		out.ExpiresAt = *code.ExpiresAt
	}

	return out, nil
}

// Set writes raw secret bytes to name after verifying EffectivePolicy.ReadOnly.
func (c *Client) Set(ctx context.Context, name string, raw []byte) error {
	mount, err := c.requireWritable(ctx, name)
	if err != nil {
		return err
	}

	buf := rawSecretBytes(slices.Clone(raw))
	defer clear(buf)

	if err := c.gp.Set(ctx, name, buf); err != nil {
		return mapStoreError(mount, err)
	}

	return nil
}

// Remove deletes the secret at name after verifying EffectivePolicy.ReadOnly.
func (c *Client) Remove(ctx context.Context, name string) error {
	mount, err := c.requireWritable(ctx, name)
	if err != nil {
		return err
	}

	if err := c.gp.Remove(ctx, name); err != nil {
		return mapStoreError(mount, err)
	}

	return nil
}

// Rename moves a secret from src to dst after verifying both mounts are writable.
func (c *Client) Rename(ctx context.Context, src, dst string) error {
	if _, err := c.requireWritable(ctx, src); err != nil {
		return err
	}

	dstMount, err := c.requireWritable(ctx, dst)
	if err != nil {
		return err
	}

	if err := c.gp.Rename(ctx, src, dst); err != nil {
		return mapStoreError(dstMount, err)
	}

	return nil
}

// Copy copies a secret from src to dst after verifying dst is writable.
func (c *Client) Copy(ctx context.Context, src, dst string) error {
	dstMount, err := c.requireWritable(ctx, dst)
	if err != nil {
		return err
	}

	if err := c.gp.Copy(ctx, src, dst); err != nil {
		return mapStoreError(dstMount, err)
	}

	return nil
}

// GeneratePassword generates a password via pkg/gopass/api.GeneratePassword.
func (c *Client) GeneratePassword(ctx context.Context, opts controller.GeneratePasswordOpts) (string, error) {
	apiOpts := api.PasswordGenOptions{
		Mount:   opts.Mount,
		Length:  opts.Length,
		Symbols: opts.Symbols,
		Strict:  opts.Strict,
	}

	switch opts.Mode {
	case controller.PasswordGenModeXKCD:
		apiOpts.Mode = api.PasswordGenXKCD
		if opts.Words > 0 {
			apiOpts.Length = opts.Words
		}

		apiOpts.XKCDDelimiter = opts.Separator
	case controller.PasswordGenModeMemorable:
		apiOpts.Mode = api.PasswordGenMemorable
	case controller.PasswordGenModeStandard:
		apiOpts.Mode = api.PasswordGenStandard
	default:
		if opts.Memorable {
			if opts.Words > 0 || opts.Separator != "" {
				apiOpts.Mode = api.PasswordGenXKCD
				apiOpts.Length = opts.Words
				apiOpts.XKCDDelimiter = opts.Separator
			} else {
				apiOpts.Mode = api.PasswordGenMemorable
			}
		} else {
			apiOpts.Mode = api.PasswordGenStandard
		}
	}

	pw, err := c.gp.GeneratePassword(ctx, apiOpts)
	if err != nil {
		return "", fmt.Errorf("generate password: %w", err)
	}

	return pw, nil
}

// Sync synchronizes the root store and all mounted sub-stores.
func (c *Client) Sync(ctx context.Context) error {
	if err := c.gp.Sync(ctx); err != nil {
		return mapStoreError("", err)
	}

	return nil
}

// SyncMount synchronizes a single mount (or root store when mount is "" or "<root>").
func (c *Client) SyncMount(ctx context.Context, mount string) error {
	mp := normalizeMountArg(mount)
	if err := c.gp.SyncMount(ctx, mp); err != nil {
		return mapStoreError(mp, err)
	}

	return nil
}

// ListConflicts returns all materialized Git merge conflicts across all mounts.
func (c *Client) ListConflicts(ctx context.Context) ([]controller.ConflictInfo, error) {
	raw, err := c.gp.ListConflicts(ctx)
	if err != nil {
		return nil, fmt.Errorf("list conflicts: %w", err)
	}

	out := make([]controller.ConflictInfo, 0, len(raw))
	for _, cf := range raw {
		out = append(out, controller.ConflictInfo{
			BasePath:     cf.Name,
			ConflictPath: cf.ConflictPath,
			Mount:        cf.Mount,
			ShortSHA:     cf.ShortSHA,
		})
	}

	return out, nil
}

// ResolveConflict resolves a materialized Git conflict after verifying
// EffectivePolicy.ReadOnly.
func (c *Client) ResolveConflict(ctx context.Context, basePath, conflictPath, choice string) error {
	mount, err := c.requireWritable(ctx, basePath)
	if err != nil {
		return err
	}

	apiChoice, err := mapConflictChoice(choice)
	if err != nil {
		return err
	}

	if err := c.gp.ResolveConflict(ctx, basePath, conflictPath, apiChoice); err != nil {
		return mapStoreError(mount, err)
	}

	return nil
}

// Recipients returns the recipients configured on mount enriched with ADR A-13
// diagnostic statuses.
func (c *Client) Recipients(ctx context.Context, mount string) ([]controller.RecipientInfo, error) {
	mp := normalizeMountArg(mount)

	list, err := c.gp.Recipients(ctx, mp)
	if err != nil {
		return nil, mapStoreError(mp, err)
	}

	diagByID := make(map[string]api.RecipientDiagnostic)
	if diags, diagErr := c.gp.DiagnoseRecipients(ctx, mp); diagErr == nil {
		for _, d := range diags {
			if d.Recipient != "" {
				if _, exists := diagByID[d.Recipient]; !exists {
					diagByID[d.Recipient] = d
				}
			}
		}
	}

	seen := make(map[string]bool, len(list.Recipients))
	out := make([]controller.RecipientInfo, 0, len(list.Recipients))

	appendRec := func(r api.RecipientInfo, subdir string) {
		key := subdir + "\x00" + r.ID
		if seen[key] {
			return
		}

		seen[key] = true

		display := r.Formatted
		if display == "" {
			display = r.Fingerprint
		}

		if display == "" {
			display = r.ID
		}

		status := "valid"
		if !r.KeyAvailable {
			status = "missing"
		}

		diagnostic := ""
		if d, ok := diagByID[r.ID]; ok {
			status = mapDiagnosticStatus(d.Code, r.KeyAvailable)
			diagnostic = d.Message
		}

		if subdir != "" {
			if diagnostic != "" {
				diagnostic = fmt.Sprintf("[%s] %s", subdir, diagnostic)
			} else {
				diagnostic = fmt.Sprintf("[%s]", subdir)
			}
		}

		out = append(out, controller.RecipientInfo{
			ID:          r.ID,
			DisplayName: display,
			Status:      status,
			Diagnostic:  diagnostic,
		})
	}

	for _, r := range list.Recipients {
		appendRec(r, "")
	}

	for _, sub := range list.Subdirs {
		for _, r := range sub.Recipients {
			appendRec(r, sub.Dir)
		}
	}

	return out, nil
}

// AddRecipient adds recipient id to mount after verifying EffectivePolicy.ReadOnly.
func (c *Client) AddRecipient(ctx context.Context, mount, id string) error {
	mp, err := c.requireWritable(ctx, mount)
	if err != nil {
		return err
	}

	if err := c.gp.AddRecipient(ctx, mp, id); err != nil {
		return mapStoreError(mp, err)
	}

	return nil
}

// RemoveRecipient removes recipient id from mount after verifying EffectivePolicy.ReadOnly.
func (c *Client) RemoveRecipient(ctx context.Context, mount, id string) error {
	mp, err := c.requireWritable(ctx, mount)
	if err != nil {
		return err
	}

	if err := c.gp.RemoveRecipient(ctx, mp, id); err != nil {
		return mapStoreError(mp, err)
	}

	return nil
}

// RecipientPinStatuses inspects recipients.check v2 pins for mount and computes
// deterministic added/removed recipient diffs.
func (c *Client) RecipientPinStatuses(ctx context.Context, mount string) ([]controller.RecipientPinStatus, error) {
	mp := normalizeMountArg(mount)

	statuses, err := c.gp.RecipientPinStatuses(ctx, mp)
	if err != nil {
		return nil, fmt.Errorf("recipient pin statuses: %w", err)
	}

	out := make([]controller.RecipientPinStatus, 0, len(statuses))
	for _, st := range statuses {
		added, removed := diffIDs(st.OldIDs, st.NewIDs)
		out = append(out, controller.RecipientPinStatus{
			Mount:       st.Store,
			RelPath:     st.IDFile,
			Backend:     st.Crypto,
			ExpectedPin: st.OldHash,
			ActualPin:   st.NewHash,
			Added:       added,
			Removed:     removed,
			NeedsAck:    st.HasChanges,
		})
	}

	return out, nil
}

// AckRecipients updates local recipients.check v2 pins with TOCTOU verification
// against expected. Empty expected slices fail closed with controller.ErrDeclined.
func (c *Client) AckRecipients(ctx context.Context, mount string, expected []controller.RecipientPinStatus) error {
	if len(expected) == 0 {
		return controller.ErrDeclined
	}

	mp := normalizeMountArg(mount)
	apiExpected := make([]api.RecipientPinStatus, 0, len(expected))
	for _, st := range expected {
		apiExpected = append(apiExpected, api.RecipientPinStatus{
			Store:      st.Mount,
			Crypto:     st.Backend,
			IDFile:     st.RelPath,
			OldHash:    st.ExpectedPin,
			NewHash:    st.ActualPin,
			HasChanges: st.NeedsAck,
		})
	}

	if err := c.gp.AckRecipients(ctx, mp, apiExpected...); err != nil {
		return mapStoreError(mp, err)
	}

	return nil
}

// AddMount mounts an existing password store directory at alias.
func (c *Client) AddMount(ctx context.Context, alias, path string) error {
	if err := c.gp.AddMount(ctx, alias, path); err != nil {
		return fmt.Errorf("add mount: %w", err)
	}

	return nil
}

// RemoveMount unmounts an existing submount alias.
func (c *Client) RemoveMount(ctx context.Context, alias string) error {
	if err := c.gp.RemoveMount(ctx, alias); err != nil {
		return fmt.Errorf("remove mount: %w", err)
	}

	return nil
}

// CloneMount clones remoteURL and mounts it at alias.
func (c *Client) CloneMount(ctx context.Context, remoteURL, alias string) error {
	if err := c.gp.CloneMount(ctx, alias, remoteURL, ""); err != nil {
		return fmt.Errorf("clone mount: %w", err)
	}

	return nil
}

// ListPasskeys returns non-secret metadata for all stored WebAuthn passkeys.
func (c *Client) ListPasskeys(ctx context.Context) ([]controller.PasskeyInfo, error) {
	pks, err := c.gp.Passkeys(ctx)
	out := make([]controller.PasskeyInfo, 0, len(pks))
	for _, pk := range pks {
		info := controller.PasskeyInfo{
			SecretPath: pk.Name,
			RPID:       pk.RPID,
			UserName:   pk.UserName,
			CredID:     pk.CredentialID,
		}

		if pk.Created != nil {
			info.CreatedAt = *pk.Created
		}

		out = append(out, info)
	}

	if err != nil {
		return out, fmt.Errorf("list passkeys: %w", err)
	}

	return out, nil
}

// Audit runs a password-strength and duplicate audit across the store.
// Online HIBP checks occur strictly when checkHIBP is true.
func (c *Client) Audit(ctx context.Context, checkHIBP bool) ([]controller.AuditFinding, error) {
	report, err := c.gp.Audit(ctx, api.AuditOptions{
		CheckHIBP: checkHIBP,
	})
	if err != nil {
		return nil, fmt.Errorf("audit store: %w", err)
	}

	findings := make([]controller.AuditFinding, 0)
	for _, sr := range report.Secrets {
		for _, f := range sr.Findings {
			reason := f.Message
			if f.Analyzer != "" && reason != "" {
				reason = fmt.Sprintf("%s: %s", f.Analyzer, reason)
			} else if f.Analyzer != "" {
				reason = f.Analyzer
			}

			findings = append(findings, controller.AuditFinding{
				SecretPath: sr.Name,
				Severity:   f.Severity,
				Reason:     reason,
			})
		}
	}

	return findings, nil
}

func (c *Client) resolveMount(ctx context.Context, pathOrMount string) (string, error) {
	if pathOrMount == "" || pathOrMount == controller.RootMountFilter {
		return "", nil
	}

	mounts, err := c.Mounts(ctx)
	if err != nil {
		return "", err
	}

	return controller.ResolveMountForPath(pathOrMount, mounts), nil
}

func (c *Client) requireWritable(ctx context.Context, pathOrMount string) (string, error) {
	mount, err := c.resolveMount(ctx, pathOrMount)
	if err != nil {
		return "", err
	}

	pol, err := c.gp.EffectivePolicy(ctx, mount)
	if err != nil {
		return "", fmt.Errorf("effective policy: %w", err)
	}

	if pol.ReadOnly {
		target := pathOrMount
		if target == "" {
			target = controller.RootMountFilter
		}

		return "", fmt.Errorf("%w: %s", controller.ErrReadOnly, sanitize.Untrusted(target))
	}

	return mount, nil
}

func normalizeMountArg(mount string) string {
	if mount == controller.RootMountFilter {
		return ""
	}

	return strings.Trim(mount, "/")
}

func mapStoreError(mount string, err error) error {
	if err == nil {
		return nil
	}

	if errors.Is(err, api.ErrInvalidRecipientPin) {
		return &controller.RecipientPinMismatchError{
			Mount: mount,
			Cause: err,
		}
	}

	if errors.Is(err, api.ErrCallbackNotConfigured) {
		return fmt.Errorf("%w: %w", controller.ErrDeclined, err)
	}

	return err
}

func mapConflictChoice(choice string) (api.ConflictChoice, error) {
	switch strings.ToLower(strings.TrimSpace(choice)) {
	case "local", "keep-local":
		return api.ConflictKeepLocal, nil
	case "remote", "keep-remote":
		return api.ConflictKeepRemote, nil
	case "both", "keep-both":
		return api.ConflictKeepBoth, nil
	default:
		return "", fmt.Errorf("unsupported conflict choice %q", sanitize.Untrusted(choice))
	}
}

func mapDiagnosticStatus(code api.RecipientDiagnosticCode, available bool) string {
	switch code {
	case api.RecipientDiagOK:
		return "valid"
	case api.RecipientDiagExpired:
		return "expired"
	case api.RecipientDiagRevoked:
		return "revoked"
	case api.RecipientDiagMissing, api.RecipientDiagPubkeyOnly:
		return "missing"
	case api.RecipientDiagDisabled, api.RecipientDiagUnusable, api.RecipientDiagAmbiguous, api.RecipientDiagErrorCode:
		return "unusable"
	case api.RecipientDiagNonCanonical:
		if available {
			return "valid"
		}

		return "missing"
	default:
		if available {
			return "valid"
		}

		return "unusable"
	}
}

func secretToView(name, mount, revision string, sec gopass.Secret) *controller.SecretView {
	raw := slices.Clone(sec.Bytes())
	password := sec.Password()
	body := sec.Body()

	keys := sec.Keys()
	kvEntries := make([]controller.KVEntry, 0, len(keys))
	for _, k := range keys {
		vals, _ := sec.Values(k)
		kvEntries = append(kvEntries, controller.KVEntry{
			Key:    k,
			Values: slices.Clone(vals),
		})
	}

	hasOTP, isBinary, mimeType := inspectSecretMetadata(kvEntries, password, body, raw)

	ref := ""
	if target, ok := sec.Ref(); ok && target != "" {
		ref = "gopass://" + target
	}

	return &controller.SecretView{
		Path:     name,
		Mount:    mount,
		Revision: revision,
		Password: password,
		Keys:     kvEntries,
		Body:     body,
		Raw:      raw,
		Ref:      ref,
		HasOTP:   hasOTP,
		IsBinary: isBinary,
		MimeType: mimeType,
	}
}

func inspectSecretMetadata(entries []controller.KVEntry, password, body string, raw []byte) (bool, bool, string) {
	hasOTP := strings.HasPrefix(strings.TrimSpace(password), "otpauth://")
	isBinary := false
	mimeType := ""

	for _, kv := range entries {
		switch strings.ToLower(strings.TrimSpace(kv.Key)) {
		case "otpauth", "totp", "hotp":
			if hasNonEmpty(kv.Values) {
				hasOTP = true
			}
		case "content-transfer-encoding":
			if containsFold(kv.Values, "base64") {
				isBinary = true
			}
		case "content-disposition":
			if containsSubstringFold(kv.Values, "attachment") {
				isBinary = true
			}
		case "content-type":
			if len(kv.Values) > 0 && mimeType == "" {
				mimeType = strings.TrimSpace(kv.Values[0])
				if mimeType != "" && !strings.HasPrefix(strings.ToLower(mimeType), "text/") {
					isBinary = true
				}
			}
		}
	}

	if !hasOTP && hasOTPAuthLine(body) {
		hasOTP = true
	}

	if !isBinary && (bytes.IndexByte(raw, 0) >= 0 || !utf8.Valid(raw)) {
		isBinary = true
	}

	if isBinary && mimeType == "" {
		mimeType = "application/octet-stream"
	}

	return hasOTP, isBinary, mimeType
}

func hasNonEmpty(vals []string) bool {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return true
		}
	}

	return false
}

func containsFold(vals []string, target string) bool {
	for _, v := range vals {
		if strings.EqualFold(strings.TrimSpace(v), target) {
			return true
		}
	}

	return false
}

func containsSubstringFold(vals []string, sub string) bool {
	for _, v := range vals {
		if strings.Contains(strings.ToLower(v), sub) {
			return true
		}
	}

	return false
}

func hasOTPAuthLine(body string) bool {
	for line := range strings.SplitSeq(body, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "otpauth://") {
			return true
		}
	}

	return false
}

func formatRevisionAuthor(name, email string) string {
	switch {
	case name != "" && email != "":
		return fmt.Sprintf("%s <%s>", name, email)
	case name != "":
		return name
	default:
		return email
	}
}

func diffIDs(oldIDs, newIDs []string) ([]string, []string) {
	oldSet := make(map[string]struct{}, len(oldIDs))
	for _, id := range oldIDs {
		oldSet[id] = struct{}{}
	}

	newSet := make(map[string]struct{}, len(newIDs))
	for _, id := range newIDs {
		newSet[id] = struct{}{}
	}

	var added []string
	for _, id := range newIDs {
		if _, ok := oldSet[id]; !ok {
			added = append(added, id)
		}
	}

	var removed []string
	for _, id := range oldIDs {
		if _, ok := newSet[id]; !ok {
			removed = append(removed, id)
		}
	}

	slices.Sort(added)
	slices.Sort(removed)

	return added, removed
}
