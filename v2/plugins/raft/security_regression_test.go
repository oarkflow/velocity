package raft

import (
	"encoding/json"
	"testing"
)

func TestSecurity_NegativePrevLogIndexRefusedNotPanic(t *testing.T) {
	r := &Raft{}
	body, _ := json.Marshal(AppendEntriesReq{Term: 1, LeaderID: "n1", PrevLogIndex: -5})
	if _, err := r.rpcHandle(kindAppendEntries, body); err == nil {
		t.Fatal("negative PrevLogIndex must be refused")
	}
	body, _ = json.Marshal(RequestVoteReq{Term: -1, CandidateID: "n1"})
	if _, err := r.rpcHandle(kindRequestVote, body); err == nil {
		t.Fatal("negative term must be refused")
	}
}
