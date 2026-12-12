package mirrorguard

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"sort"
	"sync"
	"time"
)

const (
	EventPolicyLoaded      = "policy_loaded"
	EventFetchStarted      = "fetch_started"
	EventIntegrityVerified = "integrity_verified"
	EventIntegrityRejected = "integrity_rejected"
	EventMirrorFallback    = "mirror_fallback"
	EventCacheVerified     = "cache_verified"
	EventCacheCorrupt      = "cache_corrupt"
	EventFetchFailed       = "fetch_failed"
	EventInjectionAccepted = "injection_accepted"
)

// Event is one append-only evidence record for a mirror pull decision.
type Event struct {
	Time           time.Time `json:"time"`
	Type           string    `json:"type"`
	Key            string    `json:"key,omitempty"`
	MirrorID       string    `json:"mirror_id,omitempty"`
	FallbackTo     string    `json:"fallback_to,omitempty"`
	URL            string    `json:"url,omitempty"`
	ExpectedDigest string    `json:"expected_digest,omitempty"`
	ActualDigest   string    `json:"actual_digest,omitempty"`
	ExpectedSize   int64     `json:"expected_size,omitempty"`
	ActualSize     int64     `json:"actual_size,omitempty"`
	Attempt        int       `json:"attempt,omitempty"`
	Reason         string    `json:"reason,omitempty"`
	DurationMS     int64     `json:"duration_ms,omitempty"`
}

// AuditSink receives immutable-ish decision events.
type AuditSink interface {
	Record(Event)
}

// AuditLog writes JSON Lines events safely for concurrent pullers.
type AuditLog struct {
	mu sync.Mutex
	w  io.Writer
}

// NewAuditLog creates an audit sink backed by w.
func NewAuditLog(w io.Writer) *AuditLog {
	if w == nil {
		w = io.Discard
	}
	return &AuditLog{w: w}
}

// NewFileAuditLog appends JSON Lines events to filename.
func NewFileAuditLog(filename string) (*AuditLog, error) {
	file, err := os.OpenFile(filename, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open audit log %q: %w", filename, err)
	}
	return NewAuditLog(file), nil
}

// Record serializes one event.
func (a *AuditLog) Record(event Event) {
	if a == nil {
		return
	}
	if event.Time.IsZero() {
		event.Time = time.Now().UTC()
	} else {
		event.Time = event.Time.UTC()
	}
	if event.URL != "" {
		event.URL = redactURL(event.URL)
	}
	payload, err := json.Marshal(event)
	if err != nil {
		return
	}
	payload = append(payload, '\n')

	a.mu.Lock()
	defer a.mu.Unlock()
	_, _ = a.w.Write(payload)
}

// Close closes the underlying writer when it implements io.Closer.
func (a *AuditLog) Close() error {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if closer, ok := a.w.(io.Closer); ok {
		return closer.Close()
	}
	return nil
}

// ReadAuditEvents decodes a JSON Lines audit log.
func ReadAuditEvents(r io.Reader) ([]Event, error) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	var events []Event
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var event Event
		if err := json.Unmarshal(line, &event); err != nil {
			return nil, fmt.Errorf("decode audit event %q: %w", string(line), err)
		}
		events = append(events, event)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read audit log: %w", err)
	}
	return events, nil
}

// ReadAuditFile decodes a JSON Lines audit file.
func ReadAuditFile(filename string) ([]Event, error) {
	file, err := os.Open(filename)
	if err != nil {
		return nil, fmt.Errorf("open audit log %q: %w", filename, err)
	}
	defer file.Close()
	return ReadAuditEvents(file)
}

// DayReport summarizes one UTC calendar day.
type DayReport struct {
	Date               string `json:"date"`
	Verified           int    `json:"verified"`
	CacheHits          int    `json:"cache_hits"`
	Rejected           int    `json:"rejected"`
	Fallbacks          int    `json:"fallbacks"`
	Failures           int    `json:"failures"`
	AcceptedInjections int    `json:"accepted_injections"`
	Clean              bool   `json:"clean"`
}

// WeeklyReport is the rolling seven-day supply-chain integrity verdict.
type WeeklyReport struct {
	WindowStart              time.Time      `json:"window_start"`
	WindowEnd                time.Time      `json:"window_end"`
	Days                     []DayReport    `json:"days"`
	Totals                   map[string]int `json:"totals"`
	RootCauses               map[string]int `json:"root_causes"`
	BlockedInjectionAttempts int            `json:"blocked_injection_attempts"`
	AcceptedInjections       int            `json:"accepted_injections"`
	Clean                    bool           `json:"clean"`
}

// SummarizeWeek builds a seven UTC-day report from audit events.
func SummarizeWeek(events []Event, now time.Time, window time.Duration) WeeklyReport {
	if window <= 0 {
		window = 7 * 24 * time.Hour
	}
	now = now.UTC()
	windowStart := now.Add(-window)
	dayStart := now.Truncate(24*time.Hour).AddDate(0, 0, -6)

	report := WeeklyReport{
		WindowStart: windowStart,
		WindowEnd:   now,
		Days:        make([]DayReport, 0, 7),
		Totals:      make(map[string]int),
		RootCauses:  make(map[string]int),
		Clean:       true,
	}
	dayIndex := make(map[string]int, 7)
	for index := 0; index < 7; index++ {
		date := dayStart.AddDate(0, 0, index).Format("2006-01-02")
		dayIndex[date] = index
		report.Days = append(report.Days, DayReport{Date: date, Clean: true})
	}

	for _, event := range events {
		eventTime := event.Time.UTC()
		if eventTime.Before(windowStart) || eventTime.After(now) {
			continue
		}
		report.Totals[event.Type]++
		day, ok := dayIndex[eventTime.Format("2006-01-02")]
		if !ok {
			continue
		}
		dayReport := &report.Days[day]

		switch event.Type {
		case EventIntegrityVerified:
			dayReport.Verified++
			if event.ExpectedDigest != "" && event.ActualDigest != "" && event.ExpectedDigest != event.ActualDigest {
				report.AcceptedInjections++
				dayReport.AcceptedInjections++
				dayReport.Clean = false
			}
		case EventCacheVerified:
			dayReport.CacheHits++
		case EventIntegrityRejected:
			report.BlockedInjectionAttempts++
			dayReport.Rejected++
		case EventMirrorFallback:
			dayReport.Fallbacks++
		case EventFetchFailed:
			dayReport.Failures++
		case EventInjectionAccepted:
			report.AcceptedInjections++
			dayReport.AcceptedInjections++
			dayReport.Clean = false
		}

		if event.Reason != "" && (event.Type == EventIntegrityRejected || event.Type == EventFetchFailed) {
			report.RootCauses[event.Reason]++
		}
	}

	report.Clean = report.AcceptedInjections == 0
	return report
}

// ReadWeeklyReport reads an audit file and summarizes its last seven days.
func ReadWeeklyReport(filename string, now time.Time, window time.Duration) (WeeklyReport, error) {
	events, err := ReadAuditFile(filename)
	if err != nil {
		return WeeklyReport{}, err
	}
	return SummarizeWeek(events, now, window), nil
}

// SortedRootCauses returns root-cause counts in stable descending order.
func (r WeeklyReport) SortedRootCauses() []RootCauseCount {
	counts := make([]RootCauseCount, 0, len(r.RootCauses))
	for reason, count := range r.RootCauses {
		counts = append(counts, RootCauseCount{Reason: reason, Count: count})
	}
	sort.Slice(counts, func(i, j int) bool {
		if counts[i].Count != counts[j].Count {
			return counts[i].Count > counts[j].Count
		}
		return counts[i].Reason < counts[j].Reason
	})
	return counts
}

// RootCauseCount is one classified failure reason and occurrence count.
type RootCauseCount struct {
	Reason string `json:"reason"`
	Count  int    `json:"count"`
}

func redactURL(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.User == nil {
		return rawURL
	}
	parsed.User = nil
	return parsed.String()
}
