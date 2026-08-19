import sys
from pathlib import Path
import chromadb

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

persist_dir = PROJECT_ROOT / "data" / "chroma_db"
client = chromadb.PersistentClient(path=str(persist_dir))
col = client.get_collection("chroma_clean_kb")

data = col.get(ids=["portscan_reconnaissance_chunk_001"], include=["documents", "metadatas"])
print("=== VERBATIM CONTENT OF portscan_reconnaissance_chunk_001 ===")
if data and data["documents"]:
    print(data["documents"][0])
else:
    print("NOT FOUND!")
