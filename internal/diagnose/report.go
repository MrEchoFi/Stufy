package diagnose

import "time"

type Report struct {
	GeneratedAt     time.Time            `json:"generated_at"`
	ToolVersion     string               `json:"tool_version"`
	Platform        string               `json:"platform"`
	Distribution    string               `json:"distribution,omitempty"`
	KeyringLocation string               `json:"keyring_location"`
	DefaultAlias    string               `json:"default_alias,omitempty"`
	ActiveKeyring   string               `json:"active_keyring,omitempty"`
	Files           []FileReport         `json:"files"`
	JournalStatus   string               `json:"journal_status"`
	JournalScopes   []JournalScopeReport `json:"journal_scopes"`
	JournalSignals  []JournalSignal      `json:"journal_signals"`
	Findings        []Finding            `json:"findings"`
	Summary         Summary              `json:"summary"`
}

type FileReport struct {
	Name        string `json:"name"`
	Format      string `json:"format"`
	SizeBytes   int64  `json:"size_bytes"`
	Permissions string `json:"permissions"`
	IsActive    bool   `json:"is_active"`
	IsSymlink   bool   `json:"is_symlink"`
	Syntax      string `json:"syntax,omitempty"`
	BareLines   []int  `json:"bare_line_numbers,omitempty"`
}

type JournalScopeReport struct {
	Boot                          string `json:"boot"`
	Status                        string `json:"status"`
	ParseMode                     string `json:"parse_mode"`
	LinesRead                     int    `json:"lines_read"`
	EntriesRead                   int    `json:"entries_read"`
	RecordsScanned                int    `json:"records_scanned"`
	MalformedRecords              int    `json:"malformed_records"`
	OversizedRecords              int    `json:"oversized_records"`
	MalformedLineNumbers          []int  `json:"malformed_line_numbers,omitempty"`
	MalformedLineNumbersTruncated bool   `json:"malformed_line_numbers_truncated,omitempty"`
	MessagesUnavailable           int    `json:"messages_unavailable"`
	Limit                         int    `json:"limit"`
	LimitReached                  bool   `json:"limit_reached"`
	ErrorCode                     string `json:"error_code,omitempty"`
}

type JournalSignal struct {
	ID                string `json:"id"`
	Count             int    `json:"count"`
	CurrentBootCount  int    `json:"current_boot_count"`
	PreviousBootCount int    `json:"previous_boot_count"`
}

type Finding struct {
	ID          string   `json:"id"`
	Severity    string   `json:"severity"`
	Confidence  string   `json:"confidence"`
	Status      string   `json:"status"`
	Title       string   `json:"title"`
	Details     string   `json:"details"`
	Evidence    []string `json:"evidence"`
	Remediation string   `json:"remediation"`
}

type Summary struct {
	FilesInspected int    `json:"files_inspected"`
	Errors         int    `json:"errors"`
	Warnings       int    `json:"warnings"`
	Informational  int    `json:"informational"`
	Overall        string `json:"overall"`
}

// TextAnalysis exposes syntax-level evidence without exposing source values.
type TextAnalysis struct {
	IsKeyring            bool  `json:"is_keyring"`
	MalformedLines       []int `json:"malformed_line_numbers,omitempty"`
	BareLinesAfterSecret []int `json:"bare_lines_after_secret,omitempty"`
}
