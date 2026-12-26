import re

# Check integration test
content = open('tests/integration/test_event_ingestion.py', 'r').read()
print("=== test_event_ingestion.py ===")
print(f"  Length: {len(content)} chars")
self_calls = re.findall(r'self\._make_user_and_session', content)
print(f"  self._make_user_and_session: {len(self_calls)}")
colon_underscore = re.findall(r'composite_token, _, _ = _make_user_and_session', content)
print(f"  composite_token, _, _ calls: {len(colon_underscore)}")
csrf_pattern = re.findall(r'composite_token, csrf_raw, _ = _make_user_and_session', content)
print(f"  composite_token, csrf_raw, _ calls: {len(csrf_pattern)}")
data_event_type_name = re.findall(r'"data\.event_type_name"', content)
print(f"  data.event_type_name: {len(data_event_type_name)}")

# Check outbox test
outbox_test = open('tests/unit/test_ingest_outbox.py', 'r').read()
print(f"\n=== test_ingest_outbox.py ===")
print(f"  _FakeQuery.count: {'def count(self):' in outbox_test}")
print(f"  _FakeQuery.first: {'def first(self):' in outbox_test}")
print(f"  _FakeSession.query(*args): {'def query(self, *args' in outbox_test}")

# Check normalizer test
norm_test = open('tests/unit/test_ingest_normalizer.py', 'r').read()
print(f"\n=== test_ingest_normalizer.py ===")
data_event_type_str = '"data.event_type"'
data_severity_str = '"data.severity"'
data_category_id_str = '"data.category_id"'
print(f"  data.event_type: {data_event_type_str in norm_test}")
print(f"  data.severity: {data_severity_str in norm_test}")
print(f"  data.category_id: {data_category_id_str in norm_test}")
