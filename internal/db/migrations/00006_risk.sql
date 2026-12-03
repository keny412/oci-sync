-- SPDX-License-Identifier: Apache-2.0

-- +goose Up
ALTER TABLE platform_settings ADD COLUMN policy jsonb;
ALTER TABLE projects ADD COLUMN policy jsonb;
ALTER TABLE sync_runs DROP CONSTRAINT sync_runs_trigger_check,
    ADD CONSTRAINT sync_runs_trigger_check CHECK (trigger IN ('schedule', 'manual', 'risk'));

-- One CVE in one package version of one repository, in one project. No foreign
-- key to the registry: what was accepted stays on record when it is deleted.
CREATE TABLE risk_entries (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id    uuid NOT NULL REFERENCES projects,
    registry_id   uuid NOT NULL,
    registry      text NOT NULL,
    repository    text NOT NULL,
    vuln          text NOT NULL,
    family        text NOT NULL,
    package       text NOT NULL,
    version       text NOT NULL,
    fixed         text NOT NULL DEFAULT '',
    severity      integer NOT NULL CHECK (severity IN (3, 4)),
    kev           boolean NOT NULL,
    state         text NOT NULL CHECK (state IN ('pending', 'pending_second', 'validated', 'rejected', 'superseded', 'withdrawn')),
    expires_on    date NOT NULL,
    renews        uuid REFERENCES risk_entries,
    requested_by  uuid NOT NULL REFERENCES users,
    requester     text NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    decided_at    timestamptz
);
-- At most one request is open, and at most one is valid, for the same risk.
CREATE UNIQUE INDEX risk_entries_open ON risk_entries (project_id, registry_id, repository, vuln, family, package, version)
    WHERE state IN ('pending', 'pending_second');
CREATE UNIQUE INDEX risk_entries_valid ON risk_entries (project_id, registry_id, repository, vuln, family, package, version)
    WHERE state = 'validated';
CREATE INDEX risk_entries_project ON risk_entries (project_id, created_at DESC);

-- Append-only: the requester's version and the risk manager's are both kept.
CREATE TABLE risk_assessments (
    entry_id      uuid NOT NULL REFERENCES risk_entries,
    version       integer NOT NULL,
    author_id     uuid NOT NULL,
    author        text NOT NULL,
    by_manager    boolean NOT NULL,
    exposure      text NOT NULL,
    likelihood    integer NOT NULL CHECK (likelihood BETWEEN 1 AND 5),
    impact        integer NOT NULL CHECK (impact BETWEEN 1 AND 5),
    mitigations   text NOT NULL,
    treatment     text NOT NULL,
    justification text NOT NULL,
    expires_on    date NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (entry_id, version)
);

-- Append-only: who decided what, and why.
CREATE TABLE risk_decisions (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    entry_id   uuid NOT NULL REFERENCES risk_entries,
    actor_id   uuid NOT NULL,
    actor      text NOT NULL,
    action     text NOT NULL CHECK (action IN ('submitted', 'validated', 'rejected', 'withdrawn', 'superseded')),
    comment    text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX risk_decisions_entry ON risk_decisions (entry_id);
-- One person cannot validate the same entry twice, whatever the code does.
CREATE UNIQUE INDEX risk_decisions_once ON risk_decisions (entry_id, actor_id) WHERE action = 'validated';

CREATE TRIGGER risk_assessments_no_change BEFORE UPDATE OR DELETE ON risk_assessments
    FOR EACH ROW EXECUTE FUNCTION audit_log_immutable();
CREATE TRIGGER risk_decisions_no_change BEFORE UPDATE OR DELETE ON risk_decisions
    FOR EACH ROW EXECUTE FUNCTION audit_log_immutable();

-- Who asks cannot be who decides, whatever the code does.
-- +goose StatementBegin
CREATE FUNCTION risk_decision_not_own() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.action IN ('validated', 'rejected') AND NEW.actor_id = (SELECT requested_by FROM risk_entries WHERE id = NEW.entry_id) THEN
        RAISE EXCEPTION 'the requester cannot decide';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER risk_decisions_not_own BEFORE INSERT ON risk_decisions
    FOR EACH ROW EXECUTE FUNCTION risk_decision_not_own();

CREATE TABLE risk_reminders (
    entry_id uuid NOT NULL REFERENCES risk_entries,
    days     integer NOT NULL,
    sent_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (entry_id, days)
);

CREATE TABLE notification_settings (
    project_id uuid PRIMARY KEY REFERENCES projects,
    emails     text[] NOT NULL DEFAULT '{}',
    webhook_id uuid REFERENCES secrets,
    events     text[] NOT NULL DEFAULT '{}'
);

-- An outbox: written in the transaction of the event, sent by the builder.
CREATE TABLE notifications (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id uuid NOT NULL REFERENCES projects,
    event      text NOT NULL,
    body       jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    sent_at    timestamptz,
    message    text NOT NULL DEFAULT ''
);
CREATE INDEX notifications_old ON notifications (created_at);

-- +goose Down
DROP TABLE notifications, notification_settings, risk_reminders, risk_decisions, risk_assessments, risk_entries;
DROP FUNCTION risk_decision_not_own();
DELETE FROM sync_runs WHERE trigger = 'risk';
ALTER TABLE sync_runs DROP CONSTRAINT sync_runs_trigger_check,
    ADD CONSTRAINT sync_runs_trigger_check CHECK (trigger IN ('schedule', 'manual'));
ALTER TABLE projects DROP COLUMN policy;
ALTER TABLE platform_settings DROP COLUMN policy;
