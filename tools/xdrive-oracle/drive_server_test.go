// A self-contained Google Drive stand-in for XDRIVE live tests. It serves the
// OAuth token endpoint, Drive files/generateIds/listing and multipart media
// endpoints over HTTP/2+TLS and HTTP/3, writes <dir>/port and <dir>/pin, and
// logs every request to <dir>/requests.
package xdrive

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/apernet/quic-go/http3"
)

type fakeFile struct {
	ID          string            `json:"id,omitempty"`
	Name        string            `json:"name,omitempty"`
	MimeType    string            `json:"mimeType,omitempty"`
	Description string            `json:"description,omitempty"`
	Parents     []string          `json:"parents,omitempty"`
	Properties  map[string]string `json:"properties,omitempty"`
	Trashed     bool              `json:"trashed,omitempty"`
	CreatedTime string            `json:"createdTime,omitempty"`
	Content     []byte            `json:"-"`
}

type fakeDrive struct {
	mu      sync.Mutex
	files   map[string]*fakeFile
	nextID  int64
	nextReq int64
}

func (d *fakeDrive) newID() string {
	d.nextID++
	return fmt.Sprintf("id%06d%06d", time.Now().UnixNano()%1000000, d.nextID)
}

func (d *fakeDrive) parseMultipart(w http.ResponseWriter, r *http.Request) (*fakeFile, []byte, bool) {
	contentType := r.Header.Get("Content-Type")
	mediaType, params, err := mime.ParseMediaType(contentType)
	if err != nil || !strings.HasPrefix(mediaType, "multipart/") {
		return nil, nil, false
	}
	reader := multipart.NewReader(r.Body, params["boundary"])
	first, err := reader.NextPart()
	if err != nil {
		http.Error(w, "bad multipart", 400)
		return nil, nil, true
	}
	metaBytes, err := io.ReadAll(first)
	if err != nil {
		http.Error(w, "bad multipart metadata", 400)
		return nil, nil, true
	}
	file := &fakeFile{}
	if len(metaBytes) != 0 {
		if err := json.Unmarshal(metaBytes, file); err != nil {
			http.Error(w, "bad JSON metadata", 400)
			return nil, nil, true
		}
	}
	var content []byte
	for {
		part, err := reader.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			http.Error(w, "bad multipart part", 400)
			return nil, nil, true
		}
		block, err := io.ReadAll(part)
		if err != nil {
			http.Error(w, "bad multipart content", 400)
			return nil, nil, true
		}
		content = append(content, block...)
	}
	return file, content, false
}

func (d *fakeDrive) parseJSON(r *http.Request) (*fakeFile, bool) {
	payload, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, false
	}
	file := &fakeFile{}
	if len(payload) != 0 && string(payload) != "null" {
		if err := json.Unmarshal(payload, file); err != nil {
			return nil, false
		}
	}
	return file, true
}

func fakeQueryMatches(q, name string) bool {
	if q == "" {
		return true
	}
	terms := []string{}
	for _, marker := range []string{"name contains '", "name = '"} {
		rest := q
		for {
			at := strings.Index(rest, marker)
			if at < 0 {
				break
			}
			rest = rest[at+len(marker):]
			end := 0
			escaped := false
			for end < len(rest) {
				if escaped {
					escaped = false
				} else if rest[end] == '\\' {
					escaped = true
				} else if rest[end] == '\'' {
					break
				}
				end++
			}
			if end >= len(rest) {
				break
			}
			value := strings.ReplaceAll(strings.ReplaceAll(rest[:end], "\\'", "'"), "\\\\", "\\")
			if marker == "name = '" {
				if name == value {
					return true
				}
			} else if strings.Contains(name, value) {
				return true
			}
			terms = append(terms, value)
			rest = rest[end+1:]
		}
	}
	return len(terms) == 0 && !strings.Contains(q, "name ")
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	body, _ := json.Marshal(value)
	w.Header().Set("Content-Type", "application/json; charset=UTF-8")
	w.Header().Set("Date", time.Now().UTC().Format(http.TimeFormat))
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func (d *fakeDrive) handle(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	id := ""
	switch {
	case path == "/drive/v3/files/generateIds":
	case strings.HasPrefix(path, "/drive/v3/files/"):
		id = strings.TrimPrefix(path, "/drive/v3/files/")
		path = "/drive/v3/files/id"
	case strings.HasPrefix(path, "/upload/drive/v3/files/"):
		id = strings.TrimPrefix(path, "/upload/drive/v3/files/")
		path = "/upload/drive/v3/files/id"
	}
	if id != "" && strings.Contains(id, "/") {
		writeJSON(w, 404, map[string]any{"error": "not found"})
		return
	}

	switch {
	case path == "/token" && r.Method == http.MethodPost:
		writeJSON(w, 200, map[string]any{"access_token": "tok", "expires_in": 3600})
	case path == "/drive/v3/files/generateIds" && r.Method == http.MethodGet:
		n, _ := strconv.Atoi(r.URL.Query().Get("count"))
		if n <= 0 || n > 2048 {
			writeJSON(w, 400, map[string]any{"error": "bad count"})
			return
		}
		d.mu.Lock()
		ids := make([]string, n)
		for i := range ids {
			ids[i] = d.newID()
		}
		d.mu.Unlock()
		writeJSON(w, 200, map[string]any{"ids": ids})
	case path == "/drive/v3/files" && r.Method == http.MethodGet:
		q := r.URL.Query().Get("q")
		d.mu.Lock()
		files := make([]*fakeFile, 0, len(d.files))
		for _, f := range d.files {
			if !fakeQueryMatches(q, f.Name) {
				continue
			}
			copy := *f
			files = append(files, &copy)
		}
		d.mu.Unlock()
		writeJSON(w, 200, map[string]any{"files": files, "nextPageToken": ""})
	case path == "/drive/v3/files" && r.Method == http.MethodPost:
		meta, ok := d.parseJSON(r)
		if !ok {
			writeJSON(w, 400, map[string]any{"error": "bad json"})
			return
		}
		d.mu.Lock()
		if meta.ID == "" {
			meta.ID = d.newID()
		}
		if meta.MimeType == "" {
			meta.MimeType = "application/octet-stream"
		}
		meta.CreatedTime = time.Now().UTC().Format(time.RFC3339Nano)
		copy := *meta
		d.files[meta.ID] = &copy
		d.mu.Unlock()
		writeJSON(w, 200, map[string]any{"id": meta.ID})
	case path == "/upload/drive/v3/files" && r.Method == http.MethodPost,
		path == "/upload/drive/v3/files/id" && r.Method == http.MethodPatch:
		meta, content, multipart := d.parseMultipart(w, r)
		if multipart {
			return
		}
		if meta == nil {
			writeJSON(w, 400, map[string]any{"error": "bad multipart"})
			return
		}
		d.mu.Lock()
		if id != "" {
			meta.ID = id
		}
		if meta.ID == "" {
			meta.ID = d.newID()
		}
		existing := d.files[meta.ID]
		if existing == nil {
			meta.MimeType = "application/octet-stream"
			if meta.CreatedTime == "" {
				meta.CreatedTime = time.Now().UTC().Format(time.RFC3339Nano)
			}
			copy := *meta
			d.files[meta.ID] = &copy
			existing = &copy
		}
		if meta.Description != "" {
			existing.Description = meta.Description
		}
		if meta.Name != "" {
			existing.Name = meta.Name
		}
		if meta.MimeType != "" {
			existing.MimeType = meta.MimeType
		}
		if meta.Parents != nil {
			existing.Parents = meta.Parents
		}
		if meta.Properties != nil {
			existing.Properties = meta.Properties
		}
		if content != nil {
			existing.Content = content
		}
		replyID := existing.ID
		d.mu.Unlock()
		writeJSON(w, 200, map[string]any{"id": replyID})
	case path == "/drive/v3/files/id" && r.Method == http.MethodGet:
		d.mu.Lock()
		file := d.files[id]
		if file == nil {
			d.mu.Unlock()
			w.Header().Set("Date", time.Now().UTC().Format(http.TimeFormat))
			writeJSON(w, 404, map[string]any{"error": "not found"})
			return
		}
		if r.URL.Query().Get("alt") == "media" {
			content := append([]byte(nil), file.Content...)
			d.mu.Unlock()
			w.Header().Set("Date", time.Now().UTC().Format(http.TimeFormat))
			w.Header().Set("Content-Type", "application/octet-stream")
			w.WriteHeader(200)
			_, _ = w.Write(content)
			return
		}
		copy := *file
		d.mu.Unlock()
		writeJSON(w, 200, &copy)
	case path == "/drive/v3/files/id" && r.Method == http.MethodPatch:
		if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/") {
			meta, content, multipart := d.parseMultipart(w, r)
			if multipart {
				return
			}
			if meta == nil {
				writeJSON(w, 400, map[string]any{"error": "bad multipart"})
				return
			}
			d.mu.Lock()
			file := d.files[id]
			if file == nil {
				d.mu.Unlock()
				writeJSON(w, 404, map[string]any{"error": "not found"})
				return
			}
			if meta.Description != "" {
				file.Description = meta.Description
			}
			if meta.Name != "" {
				file.Name = meta.Name
			}
			if meta.Properties != nil {
				file.Properties = meta.Properties
			}
			file.Content = content
			d.mu.Unlock()
			writeJSON(w, 200, map[string]any{"id": id})
			return
		}
		meta, ok := d.parseJSON(r)
		if !ok {
			writeJSON(w, 400, map[string]any{"error": "bad json"})
			return
		}
		d.mu.Lock()
		file := d.files[id]
		if file == nil {
			d.mu.Unlock()
			writeJSON(w, 404, map[string]any{"error": "not found"})
			return
		}
		if meta.Description != "" {
			file.Description = meta.Description
		}
		if meta.Name != "" {
			file.Name = meta.Name
		}
		if meta.Properties != nil {
			file.Properties = meta.Properties
		}
		d.mu.Unlock()
		writeJSON(w, 200, map[string]any{"id": id})
	case path == "/drive/v3/files/id" && r.Method == http.MethodDelete:
		d.mu.Lock()
		_, found := d.files[id]
		delete(d.files, id)
		d.mu.Unlock()
		if !found {
			writeJSON(w, 404, map[string]any{"error": "not found"})
			return
		}
		w.Header().Set("Date", time.Now().UTC().Format(http.TimeFormat))
		w.WriteHeader(204)
	default:
		writeJSON(w, 404, map[string]any{"error": "unhandled route"})
	}
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(status int) {
	r.status = status
	r.ResponseWriter.WriteHeader(status)
}

func TestXrayRustDriveServer(t *testing.T) {
	dir := os.Getenv("XDRIVE_DRIVE_SERVER_DIR")
	if dir == "" {
		t.Skip("XDRIVE_DRIVE_SERVER_DIR is not set")
	}
	drive := &fakeDrive{files: make(map[string]*fakeFile)}
	logFile, err := os.Create(filepath.Join(dir, "requests"))
	if err != nil {
		t.Fatal(err)
	}
	var logMu sync.Mutex
	debugLog := os.Getenv("XDRIVE_DRIVE_LOG")
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &statusRecorder{ResponseWriter: w, status: 200}
		drive.handle(rec, r)
		line := fmt.Sprintf("served %s %s %s %s %d", r.Proto, r.Method, r.Host, r.URL.RequestURI(), rec.status)
		logMu.Lock()
		fmt.Fprintln(logFile, line)
		if debugLog != "" {
			if f, err := os.OpenFile(debugLog, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644); err == nil {
				fmt.Fprintln(f, line)
				f.Close()
			}
		}
		logMu.Unlock()
	})

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1),
		DNSNames:  []string{"www.googleapis.com", "oauth2.googleapis.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	pin := sha256.Sum256(der)

	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := tcp.Addr().(*net.TCPAddr).Port
	udp, err := net.ListenPacket("udp", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		t.Fatal(err)
	}
	h2 := &http.Server{Handler: handler, TLSConfig: &tls.Config{Certificates: []tls.Certificate{certificate},
		NextProtos: []string{"h2", "http/1.1"}}}
	go h2.ServeTLS(tcp, "", "")
	h3 := &http3.Server{Handler: handler, TLSConfig: &tls.Config{Certificates: []tls.Certificate{certificate},
		NextProtos: []string{"h3"}}}
	go h3.Serve(udp)

	if err := os.WriteFile(filepath.Join(dir, "pin"), []byte(hex.EncodeToString(pin[:])), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "port"), []byte(strconv.Itoa(port)), 0o644); err != nil {
		t.Fatal(err)
	}
	select {}
}
