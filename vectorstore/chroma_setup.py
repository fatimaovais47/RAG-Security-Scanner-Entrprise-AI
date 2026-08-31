import chromadb
from chromadb.config import Settings

def get_chroma_client(persist_directory: str = "./chroma_db", auth_enabled: bool = False):
    """
    Initializes a ChromaDB client.
    In a real scenario, we might have auth enabled or disabled. We allow passing auth_enabled 
    to simulate different configurations for the auditor to check.
    """
    
    # Simulate some insecure defaults for demo purposes unless overridden
    settings = Settings(
        persist_directory=persist_directory,
        anonymized_telemetry=False,
    )
    
    client = chromadb.PersistentClient(path=persist_directory, settings=settings)
    
    # We will simulate configuration metadata attaching to the client
    # so our auditor can inspect it.
    client._simulated_config = {
        "auth_enabled": auth_enabled,
        "encryption_at_rest": False, # Hardcoded insecure for demo
        "network_exposure": "0.0.0.0", # Public exposure
        "top_k_default": 20 # Overly broad retrieval
    }
    
    return client

def add_documents(client, collection_name: str, documents: list, metadatas: list, ids: list):
    """Helper to add documents to a collection."""
    collection = client.get_or_create_collection(name=collection_name)
    collection.add(
        documents=documents,
        metadatas=metadatas,
        ids=ids
    )
    return collection
