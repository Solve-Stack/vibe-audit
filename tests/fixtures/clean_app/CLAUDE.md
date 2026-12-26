# Production Guardrails

- Never hardcode secrets; read from `process.env`.
- Every Supabase table MUST enable RLS and define explicit policies.
- Verify all webhook signatures before parsing payloads.
