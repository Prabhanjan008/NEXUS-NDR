import os
import pytest
import pandas as pd
from app.utils.dataset_loader import DatasetLoader, DatasetLoaderError


def test_loader_valid_file():
    loader = DatasetLoader()
    # Path to sample dataset
    sample_path = "data/samples/sample_flows.csv"
    if not os.path.exists(sample_path):
        sample_path = "../data/samples/sample_flows.csv"
    
    df = loader.load_dataset(sample_path)
    assert isinstance(df, pd.DataFrame)
    assert not df.empty
    assert len(df) > 0


def test_loader_file_not_found():
    loader = DatasetLoader()
    with pytest.raises(DatasetLoaderError, match="not found"):
        loader.load_dataset("data/non_existent_file.csv")


def test_loader_unsupported_extension(tmp_path):
    bad_file = tmp_path / "payload.exe"
    bad_file.write_text("malicious")
    loader = DatasetLoader(allowed_base_dirs=[str(tmp_path)])
    with pytest.raises(DatasetLoaderError, match="Unsupported file format"):
        loader.load_dataset(str(bad_file))


def test_loader_empty_file(tmp_path):
    empty_file = tmp_path / "empty.csv"
    empty_file.touch()
    loader = DatasetLoader(allowed_base_dirs=[str(tmp_path)])
    with pytest.raises(DatasetLoaderError, match="empty"):
        loader.load_dataset(str(empty_file))


def test_loader_chunk_streaming():
    loader = DatasetLoader()
    sample_path = "data/samples/sample_flows.csv"
    if not os.path.exists(sample_path):
        sample_path = "../data/samples/sample_flows.csv"

    chunks = list(loader.stream_chunks(sample_path, chunk_size=5))
    assert len(chunks) > 1
    assert all(isinstance(c, pd.DataFrame) for c in chunks)
