BEGIN;
CREATE TABLE public.postmark_inbound_receipts (
  client_id uuid NOT NULL REFERENCES public.clients(id) ON DELETE CASCADE,
  delivery_id text NOT NULL,
  conversation_id uuid NOT NULL REFERENCES public.conversations(id) ON DELETE CASCADE,
  sender text NOT NULL,
  message_ref text,
  received_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (client_id, delivery_id)
);
CREATE INDEX postmark_inbound_thread_lookup
  ON public.postmark_inbound_receipts (client_id, sender, message_ref);
ALTER TABLE public.postmark_inbound_receipts ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.postmark_inbound_receipts FROM PUBLIC, anon, authenticated;
COMMIT;
