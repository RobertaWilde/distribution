package mirrorguard

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"
)

func TestAuditLogRecordsConcurrentJSONLines(t *testing.T) {
	t.Parallel()
	var buffer bytes.Buffer
	audit := NewAuditLog(&buffer)

	done := make(chan struct{})
	for range 20 {
		go func() {
			defer func() { done <- struct{}{} }()
			for range 50 {
				audit.Record(Event{Type: EventIntegrityVerified, Key: "artifact"})
			}
		}()
	}
	for range 20 {
		<-done
	}

	events, err := ReadAuditEvents(&buffer)
	if err != nil {
		t.Fatalf("ReadAuditEvents() error: %v", err)
	}
	if len(events) != 1000 {
		t.Fatalf("recorded %d events, want 1000", len(events))
	}
	for _, event := range events {
		if event.Time.IsZero() {
			t.Fatal("event time was not populated")
		}
		if event.Type != EventIntegrityVerified {
			t.Fatalf("unexpected event type %q", event.Type)
		}
	}
}

func TestSummarizeWeekBlocksDailyInjectionsWithoutAcceptingThem(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	events := make([]Event, 0, 42)

	for day := 0; day < 7; day++ {
		dayTime := time.Date(2026, 12, 6+day, 8, 0, 0, 0, time.UTC)
		events = append(events,
			Event{Time: dayTime, Type: EventIntegrityVerified, Key: "artifact", ExpectedDigest: "sha256:good", ActualDigest: "sha256:good"},
			Event{Time: dayTime.Add(time.Minute), Type: EventCacheVerified, Key: "artifact"},
			Event{
				Time:           dayTime.Add(2 * time.Minute),
				Type:           EventIntegrityRejected,
				Key:            "artifact",
				MirrorID:       "replaced",
				ExpectedDigest: "sha256:good",
				ActualDigest:   "sha256:injected",
				Reason:         ReasonChecksumMismatch,
			},
			Event{Time: dayTime.Add(3 * time.Minute), Type: EventMirrorFallback, Key: "artifact", MirrorID: "replaced", FallbackTo: "baseline", Reason: ReasonChecksumMismatch},
			Event{Time: dayTime.Add(4 * time.Minute), Type: EventIntegrityVerified, Key: "artifact", MirrorID: "baseline", ExpectedDigest: "sha256:good", ActualDigest: "sha256:good"},
			Event{Time: dayTime.Add(5 * time.Minute), Type: EventFetchFailed, Key: "other", MirrorID: "down", Reason: ReasonNetworkError},
		)
	}

	report := SummarizeWeek(events, now, 7*24*time.Hour)
	if !report.Clean {
		t.Fatalf("report should be clean after blocked attacks: %+v", report)
	}
	if report.AcceptedInjections != 0 {
		t.Fatalf("AcceptedInjections = %d, want 0", report.AcceptedInjections)
	}
	if report.BlockedInjectionAttempts != 7 {
		t.Fatalf("BlockedInjectionAttempts = %d, want 7", report.BlockedInjectionAttempts)
	}
	if len(report.Days) != 7 {
		t.Fatalf("Days length = %d, want 7", len(report.Days))
	}
	for _, day := range report.Days {
		if !day.Clean {
			t.Fatalf("day %s should be clean", day.Date)
		}
		if day.Rejected != 1 || day.Verified != 2 || day.Fallbacks != 1 || day.Failures != 1 {
			t.Fatalf("day %s counts = %+v", day.Date, day)
		}
	}
	if report.RootCauses[ReasonChecksumMismatch] != 7 {
		t.Fatalf("checksum root causes = %d, want 7", report.RootCauses[ReasonChecksumMismatch])
	}
	if report.RootCauses[ReasonNetworkError] != 7 {
		t.Fatalf("network root causes = %d, want 7", report.RootCauses[ReasonNetworkError])
	}

	payload, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}
	if !bytes.Contains(payload, []byte(`"clean":true`)) {
		t.Fatalf("JSON report does not contain clean verdict: %s", payload)
	}
}

func TestSummarizeWeekDetectsAcceptedInjection(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	events := []Event{{
		Time:           now.Add(-time.Hour),
		Type:           EventIntegrityVerified,
		ExpectedDigest: "sha256:good",
		ActualDigest:   "sha256:injected",
	}}

	report := SummarizeWeek(events, now, 7*24*time.Hour)
	if report.Clean {
		t.Fatal("mismatched verified event must make weekly report unclean")
	}
	if report.AcceptedInjections != 1 {
		t.Fatalf("AcceptedInjections = %d, want 1", report.AcceptedInjections)
	}
	if report.Days[len(report.Days)-1].Clean {
		t.Fatal("today should be marked unclean")
	}
}
