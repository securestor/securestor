-- The object store connected in Platform Admin > Storage, and the move of the artifacts to it.
-- Without a row the BLOB_ settings of the server apply, or its own disks.
CREATE TABLE storage_connection (
	only_one BOOLEAN PRIMARY KEY DEFAULT true CHECK (only_one),
	connection_id UUID NOT NULL,
	settings JSONB NOT NULL, -- no secrets
	secrets TEXT NOT NULL DEFAULT '', -- encrypted with the installation's KMS; empty: the server's own identity
	state VARCHAR(20) NOT NULL CHECK (state IN ('connected', 'copying', 'ready', 'switching', 'switched')),
	run_id UUID NOT NULL, -- new with every request, so that an interrupted run cannot finish a later one
	paused BOOLEAN NOT NULL DEFAULT false, -- uploads and deletions are refused
	copied_since TIMESTAMPTZ, -- start of the last complete pass
	files_total BIGINT NOT NULL DEFAULT 0,
	files_done BIGINT NOT NULL DEFAULT 0,
	files_copied BIGINT NOT NULL DEFAULT 0,
	bytes_copied BIGINT NOT NULL DEFAULT 0,
	unreadable INTEGER NOT NULL DEFAULT 0, -- files that were damaged before
	unreadable_accepted INTEGER NOT NULL DEFAULT 0,
	unreadable_examples JSONB NOT NULL DEFAULT '[]',
	last_error TEXT NOT NULL DEFAULT '',
	created_by VARCHAR(255) NOT NULL DEFAULT '',
	created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
	updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
	switched_at TIMESTAMPTZ
);

-- What each running server stores artifacts on. A move needs all of them.
CREATE TABLE storage_servers (
	node_id UUID PRIMARY KEY,
	hostname TEXT NOT NULL,
	store VARCHAR(20) NOT NULL CHECK (store IN ('disk', 'object_store', 'settings')),
	sees_disk BOOLEAN NOT NULL DEFAULT false, -- it has the disk that is being copied
	paused BOOLEAN NOT NULL DEFAULT false, -- and no upload is running
	seen_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Written into a bucket, so that two installations do not share one by mistake.
CREATE TABLE storage_installation (
	only_one BOOLEAN PRIMARY KEY DEFAULT true CHECK (only_one),
	installation_id UUID NOT NULL DEFAULT gen_random_uuid()
);
INSERT INTO storage_installation DEFAULT VALUES;
