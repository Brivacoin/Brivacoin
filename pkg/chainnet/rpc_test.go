package chainnet

import (
	"context"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/p2p"
	"brivacoin.local/ibr/pkg/proof"
	"brivacoin.local/ibr/pkg/rewards"
	"brivacoin.local/ibr/pkg/wallet"
	"github.com/libp2p/go-libp2p/core/network"
)

func freshWallet(t *testing.T) *wallet.Wallet {
	t.Helper()
	w, err := wallet.Generate()
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func rpcNode(t *testing.T, w *wallet.Wallet, bootstrap []string) *p2p.Node {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	seed, err := w.DeriveKey("p2p-test", nil)
	if err != nil {
		t.Fatal(err)
	}
	n, err := p2p.New(ctx, p2p.Config{Identity: seed[:], Network: "ledger-rpc-tests", AllowPrivate: true, Bootstrap: bootstrap,
		Listen: []string{fmt.Sprintf("/ip4/%s/tcp/0", net.IPv4(127, 0, 0, 1).String())}})
	if err != nil {
		t.Fatal(err)
	}
	clear(seed[:])
	t.Cleanup(func() { _ = n.Close() })
	return n
}

type unusedProofVerifier struct{}

func (unusedProofVerifier) RequestProof(context.Context, string, string, uint32) (proof.Proof, error) {
	return proof.Proof{}, errors.New("no leases in this RPC test")
}

type rpcFixture struct {
	validator, user, recipient *wallet.Wallet
	server, client           *Service
	engine                   *rewards.Engine
	cfg                      ledger.Config
}

func newRPCFixture(t *testing.T) rpcFixture {
	t.Helper()
	f := rpcFixture{validator: freshWallet(t), user: freshWallet(t), recipient: freshWallet(t)}
	f.cfg = ledger.Config{ChainID: "shardvault-rpc-test", GenesisTime: time.Now().UTC().Truncate(time.Hour).Add(-3 * time.Hour).Unix(), ValidatorPublicKey: f.validator.PublicKey()}
	serverLedger, err := ledger.New(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	clientLedger, err := ledger.New(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	serverNode := rpcNode(t, f.validator, nil)
	clientNode := rpcNode(t, f.user, serverNode.Addresses()[:1])
	f.engine, err = rewards.New(rewards.Config{Ledger: serverLedger, Signer: f.validator, Verifier: unusedProofVerifier{}})
	if err != nil {
		t.Fatal(err)
	}
	f.server, err = New(serverNode, f.validator, serverLedger, f.engine, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.server.Close)
	f.client, err = New(clientNode, f.user, clientLedger, nil, filepath.Join(t.TempDir(), "ledger.json"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.client.Close)
	return f
}

func TestIdentityTransferSubmitAndBlockSync(t *testing.T) {
	f := newRPCFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	identity, err := f.client.GetIdentity(ctx, f.server.Node.ID())
	if err != nil {
		t.Fatal(err)
	}
	if identity.Address() != f.validator.Address() || !identity.Verify(f.server.Node.ID(), GenesisID(f.cfg)) {
		t.Fatal("authenticated wallet binding differs")
	}
	if f.client.Ledger.Snapshot().Minted != 0 || f.server.Ledger.Snapshot().Minted != 0 {
		t.Fatal("test genesis was not zero-premine")
	}
	// The fixture validator attests to one prior completed proof round. Network
	// synchronization still has to verify this block's actual signature.
	b, err := f.server.Ledger.MakeBlock(0, nil, []ledger.HostWeight{{Address: f.user.Address(), Bytes: 4 << 20}})
	if err != nil {
		t.Fatal(err)
	}
	if err = b.Sign(f.validator); err != nil {
		t.Fatal(err)
	}
	if err = f.server.Ledger.ApplyBlock(b, time.Now()); err != nil {
		t.Fatal(err)
	}
	count, err := f.client.Sync(ctx, f.server.Node.ID())
	if err != nil {
		t.Fatal(err)
	}
	if count != 1 || f.client.Ledger.Tip() != f.server.Ledger.Tip() {
		t.Fatal("signed block did not synchronize")
	}
	recipientBefore := f.client.Ledger.Balance(f.recipient.Address())
	tx, err := ledger.NewTransfer(f.cfg, f.user, f.recipient.Address(), ledger.AtomsPerIBR, 1)
	if err != nil {
		t.Fatal(err)
	}
	bad := tx
	bad.Signature = append([]byte(nil), tx.Signature...)
	bad.Signature[0] ^= 1
	if _, err = f.client.Submit(ctx, f.server.Node.ID(), bad); err == nil {
		t.Fatal("forged transaction signature accepted over RPC")
	}
	accepted, err := f.client.Submit(ctx, f.server.Node.ID(), tx)
	if err != nil {
		t.Fatal(err)
	}
	if accepted != tx.ID() || f.engine.Pending() != 1 {
		t.Fatal("signed transaction not queued exactly once")
	}
	if _, err = f.engine.Tick(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err = f.client.Sync(ctx, f.server.Node.ID()); err != nil {
		t.Fatal(err)
	}
	if f.client.Ledger.Balance(f.recipient.Address()) != recipientBefore+ledger.AtomsPerIBR || f.client.Ledger.Nonce(f.user.Address()) != 1 {
		t.Fatal("transfer did not reach validated client state")
	}
	if _, err = f.client.Submit(ctx, f.server.Node.ID(), tx); err == nil {
		t.Fatal("settled transaction replay accepted")
	}
}

func honestIdentity(f rpcFixture) Identity {
	i := Identity{PeerID: f.server.Node.ID(), PublicKey: f.validator.PublicKey(), Genesis: GenesisID(f.cfg)}
	i.Signature = f.validator.Sign(i.signingBytes())
	return i
}

func overrideServer(t *testing.T, s *Service, handler func(request) response) {
	t.Helper()
	s.Node.Host().SetStreamHandler(s.protocol, func(stream network.Stream) {
		defer stream.Close()
		_ = stream.SetDeadline(time.Now().Add(5 * time.Second))
		var req request
		if err := readFrame(stream, &req); err != nil {
			_ = stream.Reset()
			return
		}
		if err := writeFrame(stream, handler(req)); err != nil {
			_ = stream.Reset()
		}
	})
}

func TestRejectForgedOrReplayedIdentity(t *testing.T) {
	f := newRPCFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	for _, kind := range []string{"signature", "peer", "genesis"} {
		t.Run(kind, func(t *testing.T) {
			id := honestIdentity(f)
			switch kind {
			case "signature":
				id.Signature[0] ^= 1
			case "peer":
				id.PeerID = f.client.Node.ID()
				id.Signature = f.validator.Sign(id.signingBytes())
			case "genesis":
				id.Genesis = "different-genesis"
				id.Signature = f.validator.Sign(id.signingBytes())
			}
			overrideServer(t, f.server, func(request) response { return response{Identity: &id} })
			if _, err := f.client.GetIdentity(ctx, f.server.Node.ID()); err == nil {
				t.Fatal("invalid peer wallet binding accepted")
			}
		})
	}
}

func TestSyncRejectsCorruptBlockAndForeignEmptyGenesis(t *testing.T) {
	f := newRPCFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	b, err := f.server.Ledger.MakeBlock(0, nil, []ledger.HostWeight{{Address: f.user.Address(), Bytes: 1024}})
	if err != nil {
		t.Fatal(err)
	}
	if err = b.Sign(f.validator); err != nil {
		t.Fatal(err)
	}
	b.Signature[0] ^= 1
	id := honestIdentity(f)
	overrideServer(t, f.server, func(req request) response {
		if req.Method == "identity" {
			return response{Identity: &id}
		}
		return response{Blocks: []ledger.Block{b}}
	})
	if _, err = f.client.Sync(ctx, f.server.Node.ID()); err == nil {
		t.Fatal("corrupt validator signature accepted during sync")
	}
	if f.client.Ledger.Height() != 0 || f.client.Ledger.Snapshot().Minted != 0 {
		t.Fatal("invalid block changed state")
	}
	foreign := f.cfg
	foreign.ChainID += "-other"
	id.Genesis = GenesisID(foreign)
	id.Signature = f.validator.Sign(id.signingBytes())
	overrideServer(t, f.server, func(req request) response {
		if req.Method == "identity" {
			return response{Identity: &id}
		}
		return response{}
	})
	if _, err = f.client.Sync(ctx, f.server.Node.ID()); err == nil {
		t.Fatal("foreign empty genesis accepted as synchronized")
	}
}

func TestSubmitRequiresExactAcknowledgement(t *testing.T) {
	f := newRPCFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	id := honestIdentity(f)
	overrideServer(t, f.server, func(req request) response {
		if req.Method == "identity" {
			return response{Identity: &id}
		}
		return response{Accepted: "unrelated-transaction"}
	})
	tx, err := ledger.NewTransfer(f.cfg, f.user, f.recipient.Address(), ledger.AtomsPerIBR, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.client.Submit(ctx, f.server.Node.ID(), tx); err == nil {
		t.Fatal("unrelated acceptance receipt accepted")
	}
}

func TestWelcomePerWalletOverAuthenticatedRPC(t *testing.T) {
	f := newRPCFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	before := f.server.Ledger.Balance(f.user.Address())
	if err := f.client.RequestWelcome(ctx, f.server.Node.ID()); err != nil {
		t.Fatal(err)
	}
	if !f.client.Ledger.WelcomeClaimed(f.user.Address()) || f.client.Ledger.Balance(f.user.Address()) != before+ledger.WelcomeAmount {
		t.Fatal("welcome was not confirmed by sync")
	}
	height := f.server.Ledger.Height()
	if err := f.client.RequestWelcome(ctx, f.server.Node.ID()); err != nil {
		t.Fatal(err)
	}
	if f.server.Ledger.Height() != height {
		t.Fatal("retry minted a second welcome block")
	}
	// Two wallets on a shared connection can each claim once.
	other := freshWallet(t)
	node := rpcNode(t, other, f.server.Node.Addresses()[:1])
	l, err := ledger.New(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	client, err := New(node, other, l, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err = client.RequestWelcome(ctx, f.server.Node.ID()); err != nil {
		t.Fatal(err)
	}
	if l.Balance(other.Address()) != ledger.WelcomeAmount {
		t.Fatal("second wallet did not receive its welcome grant")
	}
	if f.server.Ledger.Snapshot().WelcomeIssued != 2*ledger.WelcomeAmount {
		t.Fatal("wrong pool accounting")
	}
}
