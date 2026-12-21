package mailbox

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/openclaw/turnwire/internal/approval"
	"github.com/openclaw/turnwire/internal/guard"
)

func (s *Service) Send(ctx context.Context, input SendInput) (SendOutput, error) {
	if err := s.chargeRequest(ctx); err != nil {
		return SendOutput{}, err
	}
	input, err := normalizeSend(input, s.maxMessageBytes)
	if err != nil {
		return SendOutput{}, err
	}
	if _, ok := s.peers[input.Destination]; !ok {
		return SendOutput{}, fmt.Errorf("%w: destination is not a configured peer", ErrInvalidInput)
	}
	binding := sendBinding(input.Destination, input.ConversationID, input.Text)
	requestKey := sendClaimKey(input.RequestID)
	release, existing, err := s.claim(requestKey, binding)
	if err != nil {
		return SendOutput{}, err
	}
	if existing != nil {
		return existing.clone(), nil
	}
	defer release()

	record := s.request(requestKey)
	messageID := record.messageID
	if messageID == "" {
		messageID, err = newID()
		if err != nil {
			return SendOutput{}, err
		}
		submitted, err := s.appendEvent(messageID, input.RequestID, input.ConversationID, eventMessageSubmitted, "accepted", "", input.Text, map[string]string{
			"direction": "outbound", "source": s.signer.Name(), "destination": input.Destination,
			"message_id": messageID, "body_sha256": hashText(input.Text),
		})
		if err != nil {
			return SendOutput{}, fmt.Errorf("record outbound proposal: %w", err)
		}
		record = requestRecord{hash: binding, messageID: messageID, createdAt: submitted.Timestamp, bodyHash: submitted.TextSHA256}
		s.setRequest(requestKey, record)
	}

	decision, reason, evaluation, guardEntry, err := s.evaluate(ctx, messageID, input.RequestID, input.ConversationID, "outbound", s.signer.Name(), input.Destination, input.Text)
	if err != nil {
		return SendOutput{}, err
	}
	base := SendOutput{Status: decision, MessageID: messageID, RequestID: input.RequestID, BodySHA256: record.bodyHash, Decision: decision, ReasonCode: reason, AuditSequence: guardEntry.Seq, AuditHead: guardEntry.EntryHash}
	if decision == guard.DecisionDeny {
		blocked, appendErr := s.appendEvent(messageID, input.RequestID, input.ConversationID, eventMessageBlocked, "denied", reason, "", messageDetails("outbound", s.signer.Name(), input.Destination, messageID))
		if appendErr != nil {
			return SendOutput{}, appendErr
		}
		base.Status, base.AuditSequence, base.AuditHead = "denied", blocked.Seq, blocked.EntryHash
		record.output, record.final = base, true
		s.setRequest(requestKey, record)
		return base, nil
	}
	if decision == guard.DecisionReview {
		approvalBinding := approval.Binding{MessageID: messageID, Direction: "outbound", Source: s.signer.Name(), Destination: input.Destination, BodySHA256: base.BodySHA256}
		approved, approvalErr := s.approvals.IsApproved(approvalBinding)
		if approvalErr != nil {
			return SendOutput{}, fmt.Errorf("check local approval: %w", approvalErr)
		}
		if !approved {
			if err := s.savePending(messageID, "outbound", s.signer.Name(), input.Destination, input.Text, reason, record.createdAt); err != nil {
				return SendOutput{}, err
			}
			pending, appendErr := s.appendEvent(messageID, input.RequestID, input.ConversationID, eventApprovalRequired, "pending", reason, "", messageDetails("outbound", s.signer.Name(), input.Destination, messageID))
			if appendErr != nil {
				return SendOutput{}, appendErr
			}
			base.Status, base.AuditSequence, base.AuditHead = "review_required", pending.Seq, pending.EntryHash
			record.output = base
			s.setRequest(requestKey, record)
			return base, nil
		}
		guardEntry, err = s.appendEvent(messageID, input.RequestID, input.ConversationID, eventApprovalConsumed, "approved", reason, "", messageDetails("outbound", s.signer.Name(), input.Destination, messageID))
		if err != nil {
			return SendOutput{}, err
		}
		decision = "review_approved"
	}

	envelope := Envelope{
		Version: 1, MessageID: messageID, RequestID: input.RequestID, ConversationID: input.ConversationID,
		Source: s.signer.Name(), Destination: input.Destination, CreatedAt: record.createdAt,
		Body: input.Text, BodySHA256: base.BodySHA256, PolicyVersion: s.policyVersion,
		GuardModel: evaluation.Model, GuardDecision: decision,
		SourceAuditSequence: guardEntry.Seq, SourceAuditHead: guardEntry.EntryHash,
	}
	if err := signEnvelope(s.signer, &envelope); err != nil {
		return SendOutput{}, err
	}
	envelopeJSON, err := json.Marshal(envelope)
	if err != nil {
		return SendOutput{}, err
	}
	details := messageDetails("outbound", s.signer.Name(), input.Destination, messageID)
	details["reason_code"] = reason
	released, err := s.appendEvent(messageID, input.RequestID, input.ConversationID, eventOutboundReleased, "released", "", string(envelopeJSON), details)
	if err != nil {
		return SendOutput{}, err
	}
	base.Status, base.Decision, base.Envelope = "released", decision, &envelope
	base.AuditSequence, base.AuditHead = released.Seq, released.EntryHash
	s.mu.Lock()
	s.sent[messageID] = envelope
	record.output, record.final = base, true
	s.requests[requestKey] = record
	s.mu.Unlock()
	return base.clone(), nil
}
