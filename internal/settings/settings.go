// Package settings reads the supervisor's local settings. Workers never load
// this file. The supervisor selects the fields needed for each task.
package settings

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/linkdata/khadga/internal/limits"
)

const (
	localFile            = ".config/khadga/khadga.json"
	maxSize              = 1 << 20
	MaxTokenBytes        = 8192
	defaultContextTokens = 65_536
)

type Model struct {
	Scheme                  string `json:"scheme"`
	Host                    string `json:"host"`
	Port                    int    `json:"port"`
	Auth                    string `json:"auth"`
	ID                      string `json:"id"`
	ContextTokens           int    `json:"context_tokens"`
	ReasoningEffort         string `json:"reasoning_effort,omitempty"`
	ReviewerID              string `json:"reviewer_id,omitempty"`
	ReviewerContextTokens   int    `json:"reviewer_context_tokens"`
	ReviewerReasoningEffort string `json:"reviewer_reasoning_effort,omitempty"`
	InnerPort               int    `json:"inner_port"`
}

// Reviewer keeps the gateway and selects the reviewer's own context and effort.
func (m Model) Reviewer() Model {
	if m.ReviewerID != "" {
		m.ID, m.ReasoningEffort = m.ReviewerID, m.ReviewerReasoningEffort
		m.ContextTokens = m.ReviewerContextTokens
	}
	return m
}

type Settings struct {
	Model      Model      `json:"model"`
	Limits     Limits     `json:"limits"`
	VirusTotal VirusTotal `json:"virustotal"`
	Sandbox    struct {
		Kit            string   `json:"kit,omitempty"`
		ReadOnlyMounts []string `json:"read_only_mounts"`
	} `json:"sandbox"`
}

type VirusTotal struct {
	CacheBytes int64  `json:"cache_bytes"`
	APIKey     string `json:"-"` // Supervisor only. Never serialize the key into tasks or checkpoints.
}

type Limits struct {
	FirstOutput    time.Duration `json:"first_output"`
	Item           time.Duration `json:"item"`
	Turns          int           `json:"turns"`
	HandoffPercent int           `json:"handoff_percent"`
}

// Defaults leaves the required, host-specific values unset.
func Defaults() Settings {
	var s Settings
	s.Model = Model{Scheme: "https", Auth: "bearer", InnerPort: 11434,
		ContextTokens: defaultContextTokens, ReviewerContextTokens: defaultContextTokens}
	s.VirusTotal.CacheBytes = 1_000_000_000
	s.Limits = Limits{FirstOutput: limits.FirstOutput, Item: limits.Item, Turns: limits.Turns, HandoffPercent: 50}
	return s
}

// Load returns the bearer token separately so it never enters a worker task
// or the settings fingerprint used to resume a project.
func Load() (Settings, string, error) {
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		return Settings{}, "", errors.New("settings require an absolute HOME")
	}
	data, err := readLocal(home)
	if errors.Is(err, os.ErrNotExist) {
		return Settings{}, "", fmt.Errorf("%w\nCreate ~/.config/khadga/khadga.json with model.host, model.port, model.id and model.token (or model.auth set to none). Run 'khadga check-settings' to verify it.", err)
	}
	if err != nil {
		return Settings{}, "", err
	}
	if len(data) > maxSize {
		return Settings{}, "", errors.New("khadga.json exceeds 1 MiB")
	}
	if err := checkObject(data); err != nil {
		return Settings{}, "", err
	}
	s := Defaults()
	var file struct {
		*Settings
		Model struct {
			*Model
			Token string `json:"token"`
		} `json:"model"`
		VirusTotal struct {
			*VirusTotal
			Key string `json:"api_key"`
		} `json:"virustotal"`
	}
	file.Settings, file.Model.Model = &s, &s.Model
	file.VirusTotal.VirusTotal = &s.VirusTotal
	duration := json.UnmarshalFunc(func(raw []byte, out *time.Duration) error {
		var text string
		if err := json.Unmarshal(raw, &text); err != nil {
			return err
		}
		d, err := time.ParseDuration(text)
		*out = d
		return err
	})
	if err := json.Unmarshal(data, &file, json.RejectUnknownMembers(true), json.WithUnmarshalers(duration)); err != nil {
		// Avoid printing the offending value in a diagnostic.
		if e, ok := errors.AsType[*json.SemanticError](err); ok {
			switch {
			case errors.Is(err, json.ErrUnknownName):
				return Settings{}, "", fmt.Errorf("unknown settings field %q", field(e.JSONPointer))
			case e.JSONPointer == "/limits/first_output" || e.JSONPointer == "/limits/item":
				return Settings{}, "", fmt.Errorf("%s: expected a Go duration string such as 30s", field(e.JSONPointer))
			default:
				return Settings{}, "", fmt.Errorf("%q: wrong type or value out of range", field(e.JSONPointer))
			}
		}
		return Settings{}, "", errors.New("invalid khadga.json")
	}
	s.VirusTotal.APIKey = file.VirusTotal.Key
	if err := s.validate(filepath.Join(home, localFile)); err != nil {
		return Settings{}, "", err
	}
	if err := s.Model.CheckGateway(file.Model.Token); err != nil {
		if s.Model.Auth == "none" {
			return Settings{}, "", errors.New("omit model.token when model.auth is none")
		}
		return Settings{}, "", fmt.Errorf("model.token requires 1 to %d printable ASCII characters without spaces", MaxTokenBytes)
	}
	return s, file.Model.Token, nil
}

// Do not follow a link from the settings directory into a project.
func readLocal(home string) ([]byte, error) {
	f, err := os.OpenFile(home, os.O_RDONLY|syscall.O_DIRECTORY, 0)
	if err != nil {
		return nil, err
	}
	for part := range strings.SplitSeq(localFile, "/") {
		flags := syscall.O_NOFOLLOW | syscall.O_CLOEXEC | syscall.O_NONBLOCK
		if part != "khadga.json" {
			flags |= syscall.O_DIRECTORY
		}
		fd, err := syscall.Openat(int(f.Fd()), part, flags, 0)
		f.Close()
		if err != nil {
			return nil, &os.PathError{Op: "open", Path: localFile, Err: err}
		}
		f = os.NewFile(uintptr(fd), part)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	stat := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || stat.Nlink != 1 || stat.Uid != uint32(os.Geteuid()) || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("~/.config/khadga/khadga.json must be a private regular file owned by you with one link (chmod 600)")
	}
	return io.ReadAll(io.LimitReader(f, maxSize+1))
}

func field(ptr jsontext.Pointer) string {
	return strings.Join(slices.Collect(ptr.Tokens()), ".")
}

// Scan the entire object before typed decoding. jsontext rejects duplicate
// decoded names in every object, even under an unknown field. Reject null
// explicitly since decoding it into a Go field would zero its default.
func checkObject(data []byte) error {
	d := jsontext.NewDecoder(bytes.NewReader(data))
	if d.PeekKind() != '{' {
		return errors.New("khadga.json must contain one JSON object")
	}
	for {
		token, err := d.ReadToken()
		if err != nil {
			if e, ok := errors.AsType[*jsontext.SyntacticError](err); ok {
				if errors.Is(e, jsontext.ErrDuplicateName) {
					return fmt.Errorf("duplicate settings field %q", field(e.JSONPointer))
				}
				return fmt.Errorf("invalid JSON at %q near byte %d", field(e.JSONPointer), e.ByteOffset)
			}
			return errors.New("invalid khadga.json")
		}
		if token.Kind() == 'n' {
			return fmt.Errorf("%q: null is not permitted", field(d.StackPointer()))
		}
		if d.StackDepth() == 0 {
			break
		}
	}
	if _, err := d.ReadToken(); err != io.EOF {
		return errors.New("unexpected data after the settings object")
	}
	return nil
}

func (m Model) validateServer() error {
	switch {
	case m.Scheme != "https" && m.Scheme != "http":
		return errors.New("model.scheme: expected http or https")
	case m.Auth != "bearer" && m.Auth != "none":
		return errors.New("model.auth: expected bearer or none")
	case !validHost(m.Host):
		return errors.New("model.host: required hostname or IP address")
	case m.Port < 1 || m.Port > 65535:
		return errors.New("model.port: required integer from 1 to 65535")
	}
	return nil
}

// CheckGateway never stores the token in settings or the run identity.
func (m Model) CheckGateway(token string) error {
	if err := m.validateServer(); err != nil {
		return err
	}
	if (m.Auth == "bearer") != (token != "") || !validToken(token) {
		return errors.New("invalid gateway credential")
	}
	return nil
}

func validToken(s string) bool {
	return len(s) <= MaxTokenBytes && strings.IndexFunc(s, func(r rune) bool { return r < '!' || r > '~' }) < 0
}

func validateSelection(prefix, id, effort string, contextTokens int) error {
	switch {
	case contextTokens < 1 || contextTokens > math.MaxInt/100:
		return fmt.Errorf("%scontext_tokens: expected 1 to %d", prefix, math.MaxInt/100)
	case strings.TrimSpace(id) == "" || strings.ContainsRune(id, 0):
		return errors.New(prefix + "id: required nonblank model identifier")
	case len(id) > 512:
		return errors.New(prefix + "id: exceeds 512 bytes")
	case len(effort) > 64 || strings.IndexFunc(effort, func(r rune) bool { return r < '!' || r > '~' }) >= 0:
		return errors.New(prefix + "reasoning_effort: expected up to 64 printable ASCII characters without spaces")
	}
	return nil
}

// ValidMountPath requires a clean absolute path below root.
func ValidMountPath(path string) bool {
	return filepath.IsAbs(path) && path != "/" && filepath.Clean(path) == path && !strings.ContainsRune(path, 0)
}

func (s Settings) validate(path string) error {
	if err := s.Model.validateServer(); err != nil {
		return err
	}
	if err := validateSelection("model.", s.Model.ID, s.Model.ReasoningEffort, s.Model.ContextTokens); err != nil {
		return err
	}
	if s.Model.ReviewerID != "" || s.Model.ReviewerReasoningEffort != "" || s.Model.ReviewerContextTokens != defaultContextTokens {
		if err := validateSelection("model.reviewer_", s.Model.ReviewerID, s.Model.ReviewerReasoningEffort, s.Model.ReviewerContextTokens); err != nil {
			return err
		}
	}
	switch {
	case !validToken(s.VirusTotal.APIKey):
		return errors.New("virustotal.api_key: expected printable ASCII without spaces")
	case s.VirusTotal.CacheBytes < 32768:
		return errors.New("virustotal.cache_bytes: expected at least 32768 bytes")
	case s.Model.InnerPort < 1 || s.Model.InnerPort > 65535:
		return errors.New("model.inner_port: expected 1 to 65535")
	case s.Limits.FirstOutput <= 0:
		return errors.New("limits.first_output: expected a positive duration")
	case s.Limits.Item <= 0:
		return errors.New("limits.item: expected a positive duration")
	case s.Limits.Turns < 1:
		return errors.New("limits.turns: expected a positive integer")
	case s.Limits.HandoffPercent < 1 || s.Limits.HandoffPercent > 99:
		return errors.New("limits.handoff_percent: expected 1 to 99")
	case s.Sandbox.Kit != "" && !ValidMountPath(s.Sandbox.Kit):
		return errors.New("sandbox.kit: expected a clean absolute path to a dedicated tool kit directory")
	}
	for i, mount := range s.Sandbox.ReadOnlyMounts {
		if !ValidMountPath(mount) {
			return fmt.Errorf("sandbox.read_only_mounts[%d]: expected a clean absolute path below root", i)
		}
		if path == mount || strings.HasPrefix(path, mount+"/") {
			return fmt.Errorf("sandbox.read_only_mounts[%d]: would expose khadga.json", i)
		}
	}
	return nil
}

// Keep addresses separate from schemes, port numbers, paths and credentials.
// Validation does not resolve names or open a network connection.
func validHost(host string) bool {
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Zone() == ""
	}
	host = strings.TrimSuffix(host, ".")
	if len(host) > 253 || strings.Trim(host, "0123456789.") == "" {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}
