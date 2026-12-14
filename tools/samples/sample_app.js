const API_BASE = "https://api.example.test/v2";
const STRIPE_PK = "pk_test_51Hxxxxxxxxxxxxxxxxxxxx";
export async function getInvoice(id){ return fetch(`${API_BASE}/invoices/${id}/download`); }
export async function adminStats(){ return fetch("/internal/admin/stats?debug=true"); }
if (window.FEATURE_FLAGS && window.FEATURE_FLAGS.betaAssistant) {
  fetch("/api/v2/assistant/context?include=rag_sources");
}
