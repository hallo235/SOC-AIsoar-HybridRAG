import sqlite3
import json

def audit_chromadb():
    conn = sqlite3.connect('chroma_db/chroma.sqlite3')
    cur = conn.cursor()
    print("=== CHROMADB DEEP AUDIT ===")
    
    # Collection metadata
    col = cur.execute("SELECT id, name, dimension, config_json_str, schema_str FROM collections").fetchone()
    print(f"Collection Name: {col[1]} (ID: {col[0]})")
    print(f"Dimension: {col[2]}")
    
    # Metadata count
    rows = cur.execute("SELECT id, key, string_value FROM embedding_metadata WHERE key = 'chroma:document'").fetchall()
    print(f"Total Document Chunks: {len(rows)}")
    
    # Check for duplicate chunks
    docs = [r[2] for r in rows]
    unique_docs = set(docs)
    print(f"Unique Chunks: {len(unique_docs)} / {len(docs)}")
    if len(docs) != len(unique_docs):
        print(f"WARNING: Found {len(docs) - len(unique_docs)} duplicate chunks!")
    else:
        print("Duplicate Chunk Check: CLEAN (0 duplicates)")

    # Check sources
    sources = cur.execute("SELECT string_value, count(*) FROM embedding_metadata WHERE key = 'source' GROUP BY string_value").fetchall()
    print(f"Sources distribution: {sources}")

    # Inspect first 3 chunks content
    print("\nSample Chunks:")
    for r in rows[:3]:
        print(f"  [Chunk {r[0]}] {r[2][:100]}...")

    conn.close()

if __name__ == "__main__":
    audit_chromadb()
