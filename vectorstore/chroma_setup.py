
import chromadb
from chromadb.config import Settings


def get_chroma_client(
    persist_directory="./chroma_db",
    auth_enabled=False
):
    """Create a persistent ChromaDB client."""

    settings = Settings(
        anonymized_telemetry=False
    )

    client = chromadb.PersistentClient(
        path=persist_directory,
        settings=settings
    )

    # Demo security configuration for the auditor
    client._simulated_config = {
        "auth_enabled": auth_enabled,
        "encryption_at_rest": False,
        "network_exposure": "0.0.0.0",
        "top_k_default": 4
    }

    return client


def add_documents(
    client,
    collection_name,
    documents,
    metadatas,
    ids,
    embeddings=None
):
    """Store document chunks in ChromaDB."""

    collection = client.get_or_create_collection(
        name=collection_name,
        metadata={"description": "Enterprise RAG knowledge base"}
    )

    data = {
        "documents": documents,
        "metadatas": metadatas,
        "ids": ids
    }

    if embeddings is not None:
        data["embeddings"] = embeddings

    collection.upsert(**data)

    return collection


def get_collection(client, collection_name):
    """Retrieve an existing collection."""

    return client.get_or_create_collection(
        name=collection_name
    )
