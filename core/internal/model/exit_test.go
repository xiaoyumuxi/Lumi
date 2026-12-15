package model

import "testing"

func TestResolveExitPeer(t *testing.T) {
	self := TailscalePeerInfo{StableID: "local", IP: "100.64.0.1", Self: true, ExitNodeOption: true}
	peer := TailscalePeerInfo{StableID: "peer-id", IP: "100.64.0.42", Name: "example-peer", ExitNodeOption: true}
	st := TailscaleStatus{Self: &self, Peers: []TailscalePeerInfo{self, peer, {StableID: "other", IP: "100.64.0.2"}}}
	for _, input := range []string{peer.Name, peer.IP, peer.StableID} {
		if got, ok := st.ResolveExitPeer(input); !ok || got.IP != peer.IP || got.StableID != peer.StableID {
			t.Errorf("unexpected resolution for %q: %+v", input, got)
		}
	}
	st.Peers = append(st.Peers, TailscalePeerInfo{StableID: "duplicate", Name: peer.Name, IP: "100.64.0.3", ExitNodeOption: true})
	for _, input := range []string{self.IP, self.StableID, "missing", "other", peer.Name} {
		if _, ok := st.ResolveExitPeer(input); ok {
			t.Errorf("unexpected exit match for %q", input)
		}
	}
}
