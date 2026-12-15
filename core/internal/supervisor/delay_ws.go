package supervisor

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
)

type delayWSRequest struct {
	Names       []string `json:"names"`
	URL         string   `json:"url"`
	Timeout     int      `json:"timeout"`
	Concurrency int      `json:"concurrency"`
}

type delayWSMessage struct {
	Name  string `json:"name,omitempty"`
	Delay int    `json:"delay"`
	Done  bool   `json:"done,omitempty"`
}

var delayHTTPClient = &http.Client{
	Transport: &http.Transport{
		MaxIdleConns:        64,
		MaxIdleConnsPerHost: 64,
		IdleConnTimeout:     30 * time.Second,
	},
}

func (s *Supervisor) handleProxiesDelayWS(w http.ResponseWriter, r *http.Request) {
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		InsecureSkipVerify: true,
	})
	if err != nil {
		return
	}
	defer conn.CloseNow()

	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()

	var req delayWSRequest
	if err := wsjson.Read(ctx, conn, &req); err != nil {
		return
	}
	if len(req.Names) == 0 {
		_ = wsjson.Write(ctx, conn, delayWSMessage{Done: true})
		_ = conn.Close(websocket.StatusNormalClosure, "done")
		return
	}

	testURL := req.URL
	if testURL == "" {
		testURL = s.store.Settings().DelayTestURL
	}
	if testURL == "" {
		testURL = "https://www.gstatic.com/generate_204"
	}
	timeoutMs := req.Timeout
	if timeoutMs <= 0 {
		timeoutMs = s.store.Settings().DelayTestTimeout
	}
	if timeoutMs <= 0 {
		timeoutMs = 5000
	}
	concurrency := req.Concurrency
	if concurrency <= 0 {
		concurrency = 24
	}
	if concurrency > 48 {
		concurrency = 48
	}
	if concurrency > len(req.Names) {
		concurrency = len(req.Names)
	}

	apiPort := s.store.Settings().ApiPort
	if apiPort <= 0 {
		apiPort = 9090
	}

	jobs := make(chan string, len(req.Names))
	for _, name := range req.Names {
		jobs <- name
	}
	close(jobs)

	var (
		writeMu sync.Mutex
		wg      sync.WaitGroup
	)
	writeResult := func(msg delayWSMessage) {
		writeMu.Lock()
		defer writeMu.Unlock()
		_ = wsjson.Write(ctx, conn, msg)
	}

	for range concurrency {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for name := range jobs {
				if ctx.Err() != nil {
					return
				}
				delay := probeNodeDelay(ctx, apiPort, name, testURL, timeoutMs)
				writeResult(delayWSMessage{Name: name, Delay: delay})
			}
		}()
	}

	wg.Wait()
	writeResult(delayWSMessage{Done: true})
	_ = conn.Close(websocket.StatusNormalClosure, "done")
}

func probeNodeDelay(parent context.Context, apiPort int, name, testURL string, timeoutMs int) int {
	reqCtx, cancel := context.WithTimeout(parent, time.Duration(timeoutMs+1500)*time.Millisecond)
	defer cancel()

	endpoint := fmt.Sprintf(
		"http://127.0.0.1:%d/proxies/%s/delay?url=%s&timeout=%d",
		apiPort,
		url.PathEscape(name),
		url.QueryEscape(testURL),
		timeoutMs,
	)
	httpReq, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return 0
	}
	resp, err := delayHTTPClient.Do(httpReq)
	if err != nil {
		return 0
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0
	}
	var out struct {
		Delay int `json:"delay"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return 0
	}
	return out.Delay
}
