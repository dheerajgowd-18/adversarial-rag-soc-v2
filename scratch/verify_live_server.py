import urllib.request
import json

print("=== VERIFYING LIVE DASHBOARD SERVER HTTP RESPONSE ===")

url_api = "http://127.0.0.1:8000/api/metrics"
req = urllib.request.urlopen(url_api)
status_code = req.getcode()
content_type = req.info().get_content_type()
data = json.loads(req.read().decode('utf-8'))

print(f"URL: {url_api}")
print(f"HTTP Status: {status_code}")
print(f"Content-Type: {content_type}")
print(f"Evaluated Model: {data['system_metadata']['model_evaluated']}")
print(f"Eval Set Size: {data['system_metadata']['eval_set_size']}")
print(f"Rule Gate F1: {data['table1_baseline']['rule_gate_baseline']['overall_metrics']['f1_score']}")
print(f"LLM+RAG Baseline F1: {data['table1_baseline']['agentic_llm_rag_pipeline']['overall_metrics']['f1_score']}")

url_html = "http://127.0.0.1:8000/"
req_html = urllib.request.urlopen(url_html)
print(f"\nURL: {url_html}")
print(f"HTTP Status: {req_html.getcode()}")
print(f"Content-Type: {req_html.info().get_content_type()}")
