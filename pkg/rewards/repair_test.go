package rewards

import (
	"slices"
	"testing"
)

func TestDelegatedPlacementCannotAlterContentOrExceedLimits(t *testing.T) {
	f := newRewardFixture(t)
	owner:=randomWallet(t)
	l:=f.lease(t,owner,10000,f.hosts[:1])
	a:=l.Assignments[0]
	if validateRepaired(l,l.Assignments)==nil {t.Fatal("unsigned delegation accepted")}
	l.AutoRepair=true
	if l.Verify(f.chain)==nil {t.Fatal("delegation flag not covered by owner's signature")}
	if err:=l.Sign(f.chain,owner);err!=nil {t.Fatal(err)}
	target:=a
	target.PeerID,target.Address=f.hosts[1].peer,f.hosts[1].wallet.Address()
	placements:=append(slices.Clone(l.Assignments),target)
	if err:=validateRepaired(l,placements);err!=nil {t.Fatal(err)}
	for _, mutate:=range []func(*Assignment){
		func(x *Assignment){x.Root=l.ID},
		func(x *Assignment){x.Size++},
		func(x *Assignment){x.Address=owner.Address()},
		func(x *Assignment){x.Address=a.Address},
		func(x *Assignment){x.PeerID=a.PeerID},
	}{
		bad:=slices.Clone(placements)
		mutate(&bad[1])
		if validateRepaired(l,bad)==nil {t.Fatal("invalid delegated placement accepted")}
	}
}
