// Package thoth provides a Go SDK for wrapping AI agent tools with Thoth governance.
// It instruments tool calls with pre-enforcement checks and post-execution event emission.
package thoth

import (
	"strings"
	"time"

	"github.com/google/uuid"
)

func tenantScopedEventID(tenantID string) string {
	tenant := strings.TrimSpace(tenantID)
	if tenant == "" {
		tenant = "unknown"
	}
	return tenant + ":" + uuid.NewString()
}

// EnforcementMode is the mode label a client sends with each request. It does
// not change what the SDK does: the SDK applies the decision Thoth returns, and
// whether an agent observes or enforces is set in Thoth for the agent.
type EnforcementMode string

const (
	// Observe labels requests "observe".
	Observe EnforcementMode = "observe"
	// StepUp labels requests "step_up".
	StepUp EnforcementMode = "step_up"
	// Block labels requests "block" (the default).
	Block EnforcementMode = "block"
	// Progressive labels requests "progressive".
	Progressive EnforcementMode = "progressive"
)

// SourceType identifies who originated the action.
type SourceType string

const (
	SourceAgentToolCall SourceType = "agent_tool_call"
	SourceAgentLLM      SourceType = "agent_llm_invocation"
)

// EventType classifies behavioral events.
type EventType string

const (
	EventToolCallPre   EventType = "TOOL_CALL_PRE"
	EventToolCallPost  EventType = "TOOL_CALL_POST"
	EventToolCallBlock EventType = "TOOL_CALL_BLOCK"
	EventLLMInvocation EventType = "LLM_INVOCATION"
)

// DecisionType is the outcome returned by the enforcer.
type DecisionType string

const (
	DecisionAllow   DecisionType = "ALLOW"
	DecisionBlock   DecisionType = "BLOCK"
	DecisionStepUp  DecisionType = "STEP_UP"
	DecisionModify  DecisionType = "MODIFY"
	DecisionDefer   DecisionType = "DEFER"
	DecisionObserve DecisionType = "observe"
)

// ttlDays is the default TTL for behavioral events (90 days).
const ttlDays = 90

// BehavioralEventInput is the canonical SDK payload for behavioral telemetry.
// It matches the enforcer/eventingestor contract and avoids legacy-only fields.
type BehavioralEventInput struct {
	AgentID            string
	TenantID           string
	SessionID          string
	UserID             string
	Purpose            string
	DataClassification string
	TaskContext        map[string]any
	InitiatedBy        string
	TaskID             string
	DelegationChain    []string
	SourceType         SourceType
	EventType          EventType
	ToolName           string
	Content            string
	Metadata           map[string]any
	ApprovedScope      []string
	EnforcementMode    EnforcementMode
	SessionToolCalls   []string
	OccurredAt         time.Time
	ViolationID        string
}

// BehavioralEvent represents a single observable action by the agent.
type BehavioralEvent struct {
	EventID            string          `json:"event_id"`
	TenantID           string          `json:"tenant_id"`
	AgentID            string          `json:"agent_id,omitempty"`
	SessionID          string          `json:"session_id"`
	UserID             string          `json:"user_id"`
	Purpose            string          `json:"purpose,omitempty"`
	DataClassification string          `json:"data_classification,omitempty"`
	TaskContext        map[string]any  `json:"task_context,omitempty"`
	InitiatedBy        string          `json:"initiated_by,omitempty"`
	TaskID             string          `json:"task_id,omitempty"`
	DelegationChain    []string        `json:"delegation_chain,omitempty"`
	SourceType         SourceType      `json:"source_type"`
	EventType          EventType       `json:"event_type"`
	ToolName           string          `json:"tool_name,omitempty"`
	Content            string          `json:"content"`
	Metadata           map[string]any  `json:"metadata"`
	ApprovedScope      []string        `json:"approved_scope"`
	EnforcementMode    EnforcementMode `json:"enforcement_mode"`
	SessionToolCalls   []string        `json:"session_tool_calls"`
	OccurredAt         time.Time       `json:"occurred_at"`
	TTL                int64           `json:"ttl"`
	ViolationID        string          `json:"violation_id,omitempty"`
}

// NewBehavioralEvent constructs a BehavioralEvent with a generated ID, current timestamp,
// and a TTL set to 90 days from now.
func NewBehavioralEvent(input BehavioralEventInput) BehavioralEvent {
	occurredAt := input.OccurredAt.UTC()
	if occurredAt.IsZero() {
		occurredAt = time.Now().UTC()
	}
	if input.SourceType == "" {
		input.SourceType = SourceAgentToolCall
	}
	if input.Metadata == nil {
		input.Metadata = map[string]any{}
	}
	if input.ApprovedScope == nil {
		input.ApprovedScope = []string{}
	}
	if input.SessionToolCalls == nil {
		input.SessionToolCalls = []string{}
	}
	if input.TaskContext == nil {
		input.TaskContext = map[string]any{}
	}
	if input.DelegationChain == nil {
		input.DelegationChain = []string{}
	}
	return BehavioralEvent{
		EventID:            tenantScopedEventID(input.TenantID),
		TenantID:           input.TenantID,
		AgentID:            input.AgentID,
		SessionID:          input.SessionID,
		UserID:             input.UserID,
		Purpose:            input.Purpose,
		DataClassification: input.DataClassification,
		TaskContext:        input.TaskContext,
		InitiatedBy:        input.InitiatedBy,
		TaskID:             input.TaskID,
		DelegationChain:    input.DelegationChain,
		SourceType:         input.SourceType,
		EventType:          input.EventType,
		ToolName:           input.ToolName,
		Content:            ensureContent(input.Content, input.EventType),
		Metadata:           input.Metadata,
		ApprovedScope:      input.ApprovedScope,
		EnforcementMode:    input.EnforcementMode,
		SessionToolCalls:   input.SessionToolCalls,
		OccurredAt:         occurredAt,
		TTL:                occurredAt.Add(ttlDays * 24 * time.Hour).Unix(),
		ViolationID:        input.ViolationID,
	}
}

func ensureContent(content string, eventType EventType) string {
	if strings.TrimSpace(content) != "" {
		return content
	}
	switch eventType {
	case EventToolCallPre:
		return "tool invocation requested"
	case EventToolCallPost:
		return "tool invocation completed"
	case EventToolCallBlock:
		return "tool invocation blocked"
	case EventLLMInvocation:
		return "llm invocation telemetry"
	default:
		return "behavioral event"
	}
}

// EnforcementDecision is the response from the enforcer service.
type EnforcementDecision struct {
	Decision              DecisionType   `json:"decision"`
	AuthorizationDecision string         `json:"authorization_decision,omitempty"`
	DecisionReasonCode    string         `json:"decision_reason_code,omitempty"`
	ActionClassification  string         `json:"action_classification,omitempty"`
	ActionAttestationID   string         `json:"action_attestation_id,omitempty"`
	Reason                string         `json:"reason,omitempty"`
	ViolationID           string         `json:"violation_id,omitempty"`
	HoldToken             string         `json:"hold_token,omitempty"`
	RiskScore             float64        `json:"risk_score,omitempty"`
	LatencyMs             float64        `json:"latency_ms,omitempty"`
	PackID                string         `json:"pack_id,omitempty"`
	PackVersion           string         `json:"pack_version,omitempty"`
	RuleVersion           int            `json:"rule_version,omitempty"`
	RegulatoryRegimes     []string       `json:"regulatory_regimes,omitempty"`
	MatchedRuleIDs        []string       `json:"matched_rule_ids,omitempty"`
	MatchedControlIDs     []string       `json:"matched_control_ids,omitempty"`
	PolicyReferences      []string       `json:"policy_references,omitempty"`
	ModelSignals          []string       `json:"model_signals,omitempty"`
	Receipt               map[string]any `json:"receipt,omitempty"`
	// TerminalReceipt is the signed receipt written when a held action is approved or denied.
	TerminalReceipt          map[string]any     `json:"terminal_receipt,omitempty"`
	ProfileID                string             `json:"profile_id,omitempty"`
	ProfileVersion           string             `json:"profile_version,omitempty"`
	TenantDeclarationsStatus string             `json:"tenant_declarations_status,omitempty"`
	RiskClassification       map[string]any     `json:"risk_classification,omitempty"`
	ModifiedToolArgs         map[string]any     `json:"modified_tool_args,omitempty"`
	ModificationReason       string             `json:"modification_reason,omitempty"`
	DeferReason              string             `json:"defer_reason,omitempty"`
	DeferTimeoutSeconds      int                `json:"defer_timeout_seconds,omitempty"`
	StepUpTimeoutSeconds     int                `json:"step_up_timeout_seconds,omitempty"`
	DecisionEnvelopeVersion  string             `json:"decision_envelope_version,omitempty"`
	EnforcementTraceID       string             `json:"enforcement_trace_id,omitempty"`
	FastMLFeatures           map[string]float64 `json:"fastml_features,omitempty"`
	ScoreComponents          map[string]any     `json:"score_components,omitempty"`
	TopContributors          []map[string]any   `json:"top_contributors,omitempty"`
	DecisionEvidence         map[string]any     `json:"decision_evidence,omitempty"`
}

// CheckRequest contains all fields needed by the enforcer to produce a policy decision.
type CheckRequest struct {
	ToolName  string
	SessionID string
	AgentID   string
	TenantID  string
	UserID    string
	// IdentityBinding carries actor/tenant/user identity attributes used
	// for pre-execution binding checks.
	IdentityBinding  map[string]any
	ApprovedScope    []string
	EnforcementMode  EnforcementMode
	SessionToolCalls []string
	// ToolArgs is the normalized tool payload sent to the enforcer for
	// policy evaluation.
	ToolArgs map[string]any
	// Environment scopes policy lookup (for example, dev vs prod).
	Environment string
	// EnforcementTraceID correlates a tool call through enforcement and
	// downstream policy engines.
	EnforcementTraceID string
	// ActionAttestationID is the per-action correlation identifier used for
	// independent action attestation flows.
	ActionAttestationID string
	// SessionIntent declares the purpose of the session for HIPAA minimum-necessary
	// enforcement. When a compliance pack defines session_scopes, tools outside the
	// declared intent scope are step-up-challenged. Empty string means no intent check.
	SessionIntent string
	// Purpose declares the tool call purpose context (e.g. customer-facing).
	Purpose string
	// DataClassification is the classification label of requested data for
	// purpose/sensitivity enforcement.
	DataClassification string
	// TaskContext carries initiated_by/task_id/chain attribution.
	TaskContext map[string]any
	// ModelName is the active model identifier for this request.
	ModelName string
	// ModelProvider is the active model provider identifier for this request.
	ModelProvider string
	// ModelArtifactID identifies the active model artifact under evaluation.
	ModelArtifactID string
	// ModelArtifactVersion identifies the active model artifact version.
	ModelArtifactVersion string
	// AuthContext carries optional principal/service identity context.
	AuthContext map[string]any
	// DelegationContext carries optional delegation/task context.
	DelegationContext map[string]any
	// MCPRuntimeIdentity is an optional runtime identity for capability checks.
	MCPRuntimeIdentity string
	// RequestMetadata is optional metadata merged into enforce payload.
	RequestMetadata map[string]any
}

// Emitter is the interface for behavioral event emission backends.
type Emitter interface {
	Emit(event *BehavioralEvent)
	Close()
}

// Config holds the configuration for a Thoth-instrumented agent.
type Config struct {
	// AgentID is the unique identifier for this agent instance.
	AgentID string
	// TenantID is the customer tenant this agent operates under.
	TenantID string
	// UserID identifies the user on whose behalf the agent is acting.
	UserID string
	// IdentityBinding carries actor/tenant/user identity attributes used
	// for pre-execution binding checks.
	IdentityBinding map[string]any
	// ApprovedScope lists the tool names this agent is authorized to call.
	ApprovedScope []string
	// Enforcement is the mode label sent with each request (default Block). It
	// does not change enforcement: the SDK applies the decision Thoth returns.
	Enforcement EnforcementMode
	// EnforcerURL is the base URL of the enforcement service.
	// Defaults to APIURL when provided, otherwise "http://enforcer:8080".
	EnforcerURL string
	// APIKey is the Thoth API key for hosted authentication.
	APIKey string
	// EventIngestToken is an optional dedicated token for /v1/events/batch.
	// When set, SDK sends X-Thoth-Event-Ingest-Token on telemetry ingest calls.
	EventIngestToken string
	// APIURL is the unified tenant API base URL used for hosted event emission and,
	// when EnforcerURL is omitted, enforcement checks.
	APIURL string
	// Environment scopes policy lookup (for example, dev vs prod).
	// Defaults to "prod".
	Environment string
	// EnforcementTraceID correlates requests through enforcement and downstream
	// policy engines. Defaults to the session ID when empty.
	EnforcementTraceID string
	// ActionAttestationID sets an explicit per-action attestation identifier.
	// When empty, SDK generates a new UUID for each tool call.
	ActionAttestationID string
	// SessionIntent declares the purpose of this session for HIPAA minimum-necessary
	// enforcement. Passed on every enforce call. Empty string means no intent check.
	SessionIntent string
	// Purpose declares the default purpose context for calls from this tracer.
	Purpose string
	// DataClassification provides an optional default classification context.
	DataClassification string
	// TaskContext includes initiated_by/task_id/chain attribution metadata.
	TaskContext map[string]any
	// ModelName is the active model identifier propagated to policy checks.
	ModelName string
	// ModelProvider is the active model provider identifier propagated to
	// policy checks.
	ModelProvider string
	// ModelArtifactID identifies the active model artifact for supply-chain
	// policy checks.
	ModelArtifactID string
	// ModelArtifactVersion identifies the active model artifact version.
	ModelArtifactVersion string
	// AuthContext carries optional principal/service identity context.
	AuthContext map[string]any
	// DelegationContext carries optional delegation/task context.
	DelegationContext map[string]any
	// MCPRuntimeIdentity is an optional runtime identity for MCP capability
	// checks.
	MCPRuntimeIdentity string
	// RequestMetadata is optional metadata merged into each enforce payload.
	RequestMetadata map[string]any
	// StepUpTimeout is how long a held call waits for approval. Zero means the
	// default of 15 minutes.
	StepUpTimeout time.Duration

	// FailOpen allows tool execution when enforcement infrastructure is unavailable
	// (network error, timeout, or 5xx). Auth failures and rate limiting (429) still block.
	FailOpen bool

	// DataHandling is the resolved source-side data handling (see
	// ResolveDataHandling). Nil sends values as before.
	DataHandling *DataHandling
}

// ApplyConfigDefaults fills in zero-value fields with sensible defaults.
func ApplyConfigDefaults(cfg Config) Config {
	if cfg.EnforcerURL == "" {
		if cfg.APIURL != "" {
			cfg.EnforcerURL = cfg.APIURL
		} else {
			cfg.EnforcerURL = "http://enforcer:8080"
		}
	}
	if cfg.Enforcement == "" {
		cfg.Enforcement = Block
	}
	if cfg.Environment == "" {
		cfg.Environment = "prod"
	}
	if cfg.ApprovedScope == nil {
		cfg.ApprovedScope = []string{}
	}
	if cfg.TaskContext == nil {
		cfg.TaskContext = map[string]any{}
	}
	if cfg.AuthContext == nil {
		cfg.AuthContext = map[string]any{}
	}
	if cfg.DelegationContext == nil {
		cfg.DelegationContext = map[string]any{}
	}
	if cfg.RequestMetadata == nil {
		cfg.RequestMetadata = map[string]any{}
	}
	return cfg
}
