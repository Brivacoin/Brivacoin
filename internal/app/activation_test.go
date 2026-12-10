package app

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/chainnet"
	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/policy"
)

func TestParticipantActivationRetriesAndShowsConfirmedBalance(t *testing.T) {
	signer := runningServiceForChain(t, policy.PublicBetaPrefix+"automatic-activation")
	first := followerService(t, signer)
	second := followerService(t, signer)
	// Hide the signing RPC while participants start, as when a signer has
	// not finished coming online. A locally created wallet has no spendable IBR.
	signer.rpc.Close()
	for _, s := range []*Service{first, second} {
		s.launch()
		st := s.State()
		if !st.AutomaticWelcome || st.WelcomeClaimed || st.Balance != "0.00000000" {
			t.Fatalf("unconfirmed activation was shown as funded: %+v", st)
		}
	}

	deadline := time.Now().Add(20 * time.Second)
	for _, s := range []*Service{first, second} {
		for !strings.Contains(strings.Join(s.State().Logs, "\n"), "Wallet activation is pending.") {
			if time.Now().After(deadline) {
				t.Fatal("participant did not attempt activation while the signer was offline")
			}
			time.Sleep(25 * time.Millisecond)
		}
	}
	rpc, err := chainnet.New(signer.node, signer.wallet, signer.ledger, signer.engine, filepath.Join(signer.dir, "ledger.json"))
	if err != nil {
		t.Fatal(err)
	}
	signer.rpc = rpc
	signer.launch()
	deadline = time.Now().Add(25 * time.Second)
	for _, s := range []*Service{first, second} {
		for {
			st := s.State()
			if st.WelcomeClaimed && st.Balance == "1.00000000" && st.Overview.WelcomeRemaining == "99998.00000000" {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("automatic grant or synchronized pool did not arrive: %+v", st)
			}
			time.Sleep(25 * time.Millisecond)
		}
	}
	if signer.State().WelcomeClaimed || signer.ledger.Totals().WelcomeIssued != 2*ledger.AtomsPerIBR {
		t.Fatal("surplus automatic issuance")
	}
	// A replay after a lost acknowledgement cannot issue another welcome grant.
	if _, err := first.ClaimWelcomeBonus(); err != nil {
		t.Fatal(err)
	}
	if signer.ledger.Totals().WelcomeIssued != 2*ledger.AtomsPerIBR {
		t.Fatal("replayed claim changed lifetime issuance")
	}
}
