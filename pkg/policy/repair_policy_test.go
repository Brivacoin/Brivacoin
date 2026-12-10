package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"reflect"
	"testing"
	"time"
)

func repairHash(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
func TestRepairHeartbeatThreeMisses(t *testing.T) {
	at := time.Unix(1800000000, 0)
	o := RepairObservation{}
	for i := 0; i < 3; i++ {
		o = ObserveRepairHeartbeat(o, at.Add(time.Duration(i)*time.Minute), false)
		if o.Misses != i+1 {
			t.Fatal(o)
		}
	}
	o2 := ObserveRepairHeartbeat(o, o.At, false)
	if o2 != o {
		t.Fatal("duplicate counted")
	}
	o2 = ObserveRepairHeartbeat(o, o.At.Add(time.Second), false)
	if o2 != o {
		t.Fatal("rapid retry counted")
	}
	o2 = ObserveRepairHeartbeat(o, o.At.Add(10*time.Minute), false)
	if o2.Misses != 1 {
		t.Fatal("sleep counted as outage")
	}
	o2 = ObserveRepairHeartbeat(o, o.At.Add(time.Minute), true)
	if o2.Misses != 0 || !o2.Reachable {
		t.Fatal("success did not reset")
	}
}
func TestRepairCriticalOneSurvivor(t *testing.T) {
	at := time.Unix(1800000000, 0)
	live := RepairObservation{At: at, Reachable: true}
	dead := RepairObservation{At: at, Misses: 3}
	h := repairHash("ciphertext")
	s := []RepairShard{{Hash: h, Holders: []string{"A", "B", "C"}}}
	before := append([]string(nil), s[0].Holders...)
	p, e := PlanRepairs(s, map[string]RepairObservation{"A": dead, "B": dead, "C": live, "D": live, "E": live, "F": live}, []RepairCandidate{{"D", 5}, {"E", 5}, {"F", 5}}, at)
	if e != nil || len(p.Actions) != 3 {
		t.Fatalf("%+v %v", p, e)
	}
	for _, a := range p.Actions {
		if a.Source != "C" || !a.Critical {
			t.Fatal(a)
		}
	}
	if !reflect.DeepEqual(s[0].Holders, before) {
		t.Fatal("planner mutated manifest")
	}
}
func TestRepairOneHostExpandsWhenNewHostsAppear(t *testing.T) {
	at := time.Unix(1800000000, 0)
	live := RepairObservation{At: at, Reachable: true}
	s := []RepairShard{{repairHash("a"), []string{"A"}}}
	p, e := PlanRepairs(s, map[string]RepairObservation{"A": live, "B": live}, []RepairCandidate{{"B", 1}}, at)
	if e != nil || len(p.Actions) != 1 || p.Actions[0].Replace != "" || p.Actions[0].Destination != "B" || len(p.Degraded) != 1 {
		t.Fatalf("%+v %v", p, e)
	}
}
func TestRepairNoSurvivorsAndTransientOutage(t *testing.T) {
	at := time.Unix(1800000000, 0)
	live := RepairObservation{At: at, Reachable: true}
	s := []RepairShard{{repairHash("a"), []string{"A", "B", "C", "D"}}}
	health := map[string]RepairObservation{"A": live, "B": live, "C": live, "D": {At: at, Misses: 2}, "E": live}
	p, e := PlanRepairs(s, health, []RepairCandidate{{"E", 8}}, at)
	if e != nil || len(p.Actions) != 0 || len(p.Degraded) != 1 {
		t.Fatalf("%+v %v", p, e)
	}
	for _, id := range s[0].Holders {
		health[id] = RepairObservation{At: at, Misses: 3}
	}
	p, e = PlanRepairs(s, health, []RepairCandidate{{"E", 8}}, at)
	if e != nil || len(p.Actions) != 0 || len(p.Unavailable) != 1 {
		t.Fatalf("%+v %v", p, e)
	}
}
func TestRepairFileWideTenHostCapAndCapacity(t *testing.T) {
	at := time.Unix(1800000000, 0)
	live := RepairObservation{At: at, Reachable: true}
	health := map[string]RepairObservation{"A": live}
	s := []RepairShard{}
	cs := []RepairCandidate{}
	for i := 0; i < 20; i++ {
		id := fmt.Sprintf("H%02d", i)
		health[id] = live
		cs = append(cs, RepairCandidate{id, 1})
	}
	for i := 0; i < 10; i++ {
		s = append(s, RepairShard{repairHash(fmt.Sprint(i)), []string{"A"}})
	}
	p, e := PlanRepairs(s, health, cs, at)
	if e != nil {
		t.Fatal(e)
	}
	seen := map[string]bool{"A": true}
	for _, a := range p.Actions {
		if seen[a.Destination] {
			t.Fatal("capacity reused")
		}
		seen[a.Destination] = true
	}
	if len(seen) != MaxUploadHosts || len(p.Actions) != 9 {
		t.Fatalf("%d hosts, %d writes", len(seen), len(p.Actions))
	}
}
func TestRepairRejectsInvalidAndStale(t *testing.T) {
	at := time.Unix(1800000000, 0)
	s := []RepairShard{{repairHash("a"), []string{"A"}}}
	p, e := PlanRepairs(s, map[string]RepairObservation{"A": {At: at.Add(-2 * time.Minute), Reachable: true}}, nil, at)
	if e != nil || len(p.Actions) != 0 || len(p.Unavailable) != 1 {
		t.Fatalf("%+v %v", p, e)
	}
	s[0].Holders = append(s[0].Holders, "A")
	if _, e = PlanRepairs(s, nil, nil, at); e == nil {
		t.Fatal("duplicate holder accepted")
	}
}
