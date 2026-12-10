//go:build desktop || dev

package main

import (
	"context"
	"errors"
	"path/filepath"

	backend "brivacoin.local/ibr/internal/app"
	"brivacoin.local/ibr/pkg/chainnet"
	"brivacoin.local/ibr/pkg/ledger"
)

// App exposes only intentional local-user actions to the embedded frontend.
// P2P peers cannot invoke Wails bindings or provide local filesystem paths.
type App struct {
	ctx        context.Context
	service    *backend.Service
	startupErr error
}

type dialogFilter struct {
	name    string
	pattern string
}

func NewApp() *App                         { s, err := backend.NewFixedDesktop(""); return &App{service: s, startupErr: err} }
func (a *App) startup(ctx context.Context) { a.ctx = ctx }
func (a *App) shutdown(context.Context) {
	if a.service != nil {
		_ = a.service.Close()
	}
}
func (a *App) ready() error {
	if a.startupErr != nil {
		return a.startupErr
	}
	if a.service == nil {
		return errors.New("application initialization failed")
	}
	return nil
}
func (a *App) GetFileTransport() (string, error) {
	if err := a.ready(); err != nil {
		return "", err
	}
	return a.service.GetFileTransport(), nil
}
func (a *App) SetFileTransport(mode string) error {
	if err := a.ready(); err != nil {
		return err
	}
	return a.service.SetFileTransport(mode)
}
func (a *App) GetState() (backend.State, error) {
	if err := a.ready(); err != nil {
		return backend.State{}, err
	}
	return a.service.State(), nil
}
func (a *App) GenerateWallet() (backend.WalletPreview, error) {
	if err := a.ready(); err != nil {
		return backend.WalletPreview{}, err
	}
	return a.service.GenerateWallet()
}
func (a *App) RestoreWallet(mnemonic string) (backend.WalletPreview, error) {
	if err := a.ready(); err != nil {
		return backend.WalletPreview{}, err
	}
	return a.service.RestoreWallet(mnemonic)
}
func (a *App) StartNode(password string, allocationGB int, bootstrapText, networkConfigPath string) (backend.State, error) {
	if err := a.ready(); err != nil {
		return backend.State{}, err
	}
	return a.service.StartNode(password, allocationGB, bootstrapText, networkConfigPath)
}
func (a *App) ResizeAllocation(gb int) (backend.State, error) {
	if err := a.ready(); err != nil {
		return backend.State{}, err
	}
	return a.service.ResizeAllocation(gb)
}
func (a *App) Unlock(password string) (backend.State, error) {
	if err := a.ready(); err != nil {
		return backend.State{}, err
	}
	return a.service.UnlockDesktop(password)
}
func (a *App) ShutdownNode() error {
	if err := a.ready(); err != nil {
		return err
	}
	return a.service.Close()
}
func (a *App) ChooseUpload() (backend.Quote, error) {
	if err := a.ready(); err != nil {
		return backend.Quote{}, err
	}
	path, err := openLocalFile(a.ctx, "Choose a file to encrypt and store")
	if err != nil {
		return backend.Quote{}, err
	}
	if path == "" {
		return backend.Quote{}, errors.New("file selection cancelled")
	}
	return a.service.QuotePath(path)
}
func (a *App) QuoteDroppedFile(path string) (backend.Quote, error) {
	if err := a.ready(); err != nil {
		return backend.Quote{}, err
	}
	return a.service.QuotePath(path)
}
func (a *App) RequoteStorage(token string, untilDeleted bool) (backend.Quote, error) {
	if err := a.ready(); err != nil {
		return backend.Quote{}, err
	}
	return a.service.RequoteStorage(token, untilDeleted)
}
func (a *App) Upload(token string) (backend.FileSummary, error) {
	if err := a.ready(); err != nil {
		return backend.FileSummary{}, err
	}
	return a.service.Upload(token, 0)
}
func (a *App) DeleteFile(id string) (string, error) {
	if err := a.ready(); err != nil {
		return "", err
	}
	return a.service.DeleteFile(id)
}

func (a *App) Download(id string) (string, error) {
	if err := a.ready(); err != nil {
		return "", err
	}
	name, err := a.service.FileName(id)
	if err != nil {
		return "", err
	}
	path, err := saveLocalFile(a.ctx, "Save a verified decrypted copy", filepath.Base(name))
	if err != nil {
		return "", err
	}
	if path == "" {
		return "", errors.New("download cancelled")
	}
	if err = a.service.DownloadTo(id, path); err != nil {
		return "", err
	}
	return path, nil
}
func (a *App) Send(address, amount string) (backend.SendResult, error) {
	if err := a.ready(); err != nil {
		return backend.SendResult{}, err
	}
	return a.service.Send(address, amount)
}

func (a *App) CancelQueuedTransfer(id string) error {
	if err := a.ready(); err != nil {
		return err
	}
	return a.service.CancelQueuedTransfer(id)
}

func (a *App) RetryStorage(id string) (string, error) {
	if err := a.ready(); err != nil {
		return "", err
	}
	return a.service.RetryStorage(id)
}

func (a *App) BackupCatalog() (string, error) {
	if err := a.ready(); err != nil {
		return "", err
	}
	data, err := a.service.CatalogBackup()
	if err != nil {
		return "", err
	}
	path, err := saveLocalFile(a.ctx, "Back up encrypted file recovery metadata", "brivacoin-catalog.enc")
	if err != nil {
		return "", err
	}
	if path == "" {
		return "", errors.New("backup cancelled")
	}
	if err = backend.WriteExport(path, data); err != nil {
		return "", err
	}
	return path, nil
}
func (a *App) ImportCatalog() (string, error) {
	if err := a.ready(); err != nil {
		return "", err
	}
	path, err := openLocalFile(a.ctx, "Restore an encrypted file catalog", dialogFilter{name: "Encrypted Brivacoin catalog", pattern: "*.enc"})
	if err != nil {
		return "", err
	}
	if path == "" {
		return "", errors.New("restore cancelled")
	}
	if err = a.service.ImportCatalog(path); err != nil {
		return "", err
	}
	return "Encrypted recovery catalog restored.", nil
}

func (a *App) PickParcelAttachment() (string, error) {
	if e := a.ready(); e != nil {
		return "", e
	}
	return openLocalFile(a.ctx, "Choose attachment (maximum 50 MB)")
}
func (a *App) PrepareParcel(address, message, path, gift string) (backend.ParcelQuote, error) {
	if e := a.ready(); e != nil {
		return backend.ParcelQuote{}, e
	}
	return a.service.PrepareParcel(address, message, path, gift)
}
func (a *App) PayParcel(token string) (backend.SendResult, error) {
	if e := a.ready(); e != nil {
		return backend.SendResult{}, e
	}
	return a.service.PayParcel(token)
}
func (a *App) ParcelOutbox() ([]backend.OutboxItem, error) {
	if e := a.ready(); e != nil {
		return nil, e
	}
	return a.service.Outbox()
}
func (a *App) RetryParcel(id string) (string, error) {
	if e := a.ready(); e != nil {
		return "", e
	}
	return a.service.RetryParcel(id)
}
func (a *App) RecallParcel(id string) (string, error) {
	if err := a.ready(); err != nil {
		return "", err
	}
	return a.service.RecallParcel(id)
}

func (a *App) DeleteInboxParcel(id string) error {
	if err := a.ready(); err != nil {
		return err
	}
	return a.service.DeleteInboxParcel(id)
}

func (a *App) DeleteOutboxParcel(id string) error {
	if err := a.ready(); err != nil {
		return err
	}
	return a.service.DeleteOutboxParcel(id)
}

func (a *App) ParcelInbox() ([]chainnet.InboxItem, error) {
	if e := a.ready(); e != nil {
		return nil, e
	}
	return a.service.ParcelInbox()
}
func (a *App) ReadParcel(id string) (backend.ParcelPreview, error) {
	if e := a.ready(); e != nil {
		return backend.ParcelPreview{}, e
	}
	return a.service.ReadParcel(id)
}
func (a *App) SaveParcelAttachment(id string) (string, error) {
	if e := a.ready(); e != nil {
		return "", e
	}
	p, e := a.service.ReadParcel(id)
	if e != nil {
		return "", e
	}
	if p.Name == "" {
		return "", errors.New("no attachment")
	}
	path, e := saveLocalFile(a.ctx, "Save verified attachment (never opens automatically)", filepath.Base(p.Name))
	if e != nil || path == "" {
		return "", e
	}
	return path, a.service.SaveParcelAttachment(id, path)
}

func (a *App) GetPriceGovernance() (ledger.PriceGovernance, error) {
	if err := a.ready(); err != nil {
		return ledger.PriceGovernance{}, err
	}
	return a.service.GetPriceGovernance()
}

func (a *App) VoteStoragePrice(price string, windowStartSlot uint64) (string, error) {
	if err := a.ready(); err != nil {
		return "", err
	}
	return a.service.VoteStoragePrice(price, windowStartSlot)
}

func (a *App) ExportPeerHints() (string, error) {
	if err := a.ready(); err != nil {
		return "", err
	}
	raw, err := a.service.PublicPeerHints()
	if err != nil {
		return "", err
	}
	path, err := saveLocalFile(a.ctx, "Export this computer's public Tor contact for one year", "brivacoin-peers.json")
	if err != nil || path == "" {
		return "", err
	}
	if err = backend.WriteExport(path, raw); err != nil {
		return "", err
	}
	return path, nil
}
