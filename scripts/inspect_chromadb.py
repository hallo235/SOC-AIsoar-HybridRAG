import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import chromadb
from chromadb.config import Settings

chroma_path = Path("./chroma_db").resolve()
print(f"ChromaDB path: {chroma_path} (exists: {chroma_path.exists()})")

if chroma_path.exists():
    client = chromadb.PersistentClient(path=str(chroma_path), settings=Settings(anonymized_telemetry=False))
    colls = client.list_collections()
    print(f"Total Collections: {len(colls)}")
    for c in colls:
        cnt = c.count()
        print(f"  Collection '{c.name}': {cnt} items")
        if cnt > 0:
            sample = c.peek(1)
            print(f"    Sample metadata: {sample['metadatas']}")
