package pcaputil

import (
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestIssue1043_2(t *testing.T) {
	filename := fixturePath(t, filepath.Join("tests", "aes_wtih_magic.pcapng"))
	for i := 0; i < 200; i++ {
		count := 0
		err := OpenPcapFile(
			filename,
			WithHTTPFlow(func(flow *TrafficFlow, req *http.Request, rsp *http.Response) {
				if req == nil || req.URL == nil {
					return
				}
				reqTs, rspTs := HTTPFlowTimes(req)
				nowBase := time.Now().Add(time.Minute)
				if reqTs.After(nowBase) {
					t.Fatalf("reqTs > nowBase: reqTs=%v rspTs=%v", reqTs, rspTs)
				}
				if rspTs.After(nowBase) {
					t.Fatalf("rspTs > nowBase: reqTs=%v rspTs=%v", reqTs, rspTs)
				}
				count++
			}),
		)
		if err != nil {
			t.Fatal(err)
		}
		if count != 2 {
			t.Fatalf("iteration %d: expect count == 2, got %d", i, count)
		}
	}
}

func TestIssue1043(t *testing.T) {
	filename := fixturePath(t, filepath.Join("tests", "image.pcapng"))
	count := 0
	err := OpenPcapFile(
		filename,
		WithHTTPFlow(func(flow *TrafficFlow, req *http.Request, rsp *http.Response) {
			if req == nil || req.URL == nil {
				return
			}
			urlStr := req.URL.String()
			if !strings.Contains(strings.ToLower(urlStr), "shell.jsp") {
				return
			}
			if rsp != nil && rsp.StatusCode == 200 {
				count++
			}
			reqTs, rspTs := HTTPFlowTimes(req)
			nowBase := time.Now().Add(time.Minute)
			if reqTs.After(nowBase) {
				t.Fatalf("reqTs > nowBase: reqTs=%v rspTs=%v", reqTs, rspTs)
			}
			if rspTs.After(nowBase) {
				t.Fatalf("rspTs > nowBase: reqTs=%v rspTs=%v", reqTs, rspTs)
			}
		}),
	)
	if err != nil {
		t.Fatal(err)
	}
	if count != 5 {
		t.Fatalf("expect shell.jsp 200 count == 5, got %d", count)
	}
}
