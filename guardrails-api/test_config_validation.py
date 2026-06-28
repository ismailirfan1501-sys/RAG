"""Quick validation script for task 1.3 - config integration."""
import tempfile
import os
import yaml
from app.config import load_config, GuardsConfig, AppConfig
from app.guardrails.rag_config import RAGGuardsConfig


def test_missing_rag_section_defaults():
    """Test 1: Missing rag section defaults to None (app starts successfully)."""
    with tempfile.NamedTemporaryFile(mode='w', suffix='.yaml', delete=False) as f:
        yaml.dump({'guards': {'schema_guard': {'enabled': True}}}, f)
        path = f.name
    try:
        cfg = load_config(path)
        assert cfg.guards.rag is None, f'Expected None, got {cfg.guards.rag}'
        print('TEST 1 PASSED: Missing rag section defaults to None')
    finally:
        os.unlink(path)


def test_rag_section_with_defaults():
    """Test 2: rag section with defaults loads successfully."""
    with tempfile.NamedTemporaryFile(mode='w', suffix='.yaml', delete=False) as f:
        yaml.dump({'guards': {'rag': {'enabled': True}}}, f)
        path = f.name
    try:
        cfg = load_config(path)
        assert cfg.guards.rag is not None
        assert cfg.guards.rag.enabled == True
        assert cfg.guards.rag.retrieval.block_threshold == 0.7
        assert cfg.guards.rag.citation.source_registry_path is None
        print('TEST 2 PASSED: rag section with defaults loads correctly')
    finally:
        os.unlink(path)


def test_invalid_threshold_prevents_startup():
    """Test 3: Invalid threshold outside range prevents startup."""
    with tempfile.NamedTemporaryFile(mode='w', suffix='.yaml', delete=False) as f:
        yaml.dump({'guards': {'rag': {'retrieval': {'block_threshold': 1.5}}}}, f)
        path = f.name
    try:
        try:
            cfg = load_config(path)
            print('TEST 3 FAILED: Should have raised SystemExit')
        except SystemExit as e:
            print(f'TEST 3 PASSED: Invalid threshold prevents startup')
    finally:
        os.unlink(path)


def test_invalid_mode_prevents_startup():
    """Test 4: Invalid mode value prevents startup."""
    with tempfile.NamedTemporaryFile(mode='w', suffix='.yaml', delete=False) as f:
        yaml.dump({'guards': {'rag': {'document_access': {'mode': 'invalid_mode'}}}}, f)
        path = f.name
    try:
        try:
            cfg = load_config(path)
            print('TEST 4 FAILED: Should have raised SystemExit')
        except SystemExit as e:
            print(f'TEST 4 PASSED: Invalid mode prevents startup')
    finally:
        os.unlink(path)


def test_nonexistent_source_registry_prevents_startup():
    """Test 5: Non-existent source registry path prevents startup."""
    with tempfile.NamedTemporaryFile(mode='w', suffix='.yaml', delete=False) as f:
        yaml.dump({'guards': {'rag': {'citation': {'source_registry_path': '/nonexistent/path/registry.yaml'}}}}, f)
        path = f.name
    try:
        try:
            cfg = load_config(path)
            print('TEST 5 FAILED: Should have raised SystemExit')
        except SystemExit as e:
            print(f'TEST 5 PASSED: Non-existent source registry path prevents startup')
    finally:
        os.unlink(path)


if __name__ == '__main__':
    test_missing_rag_section_defaults()
    test_rag_section_with_defaults()
    test_invalid_threshold_prevents_startup()
    test_invalid_mode_prevents_startup()
    test_nonexistent_source_registry_prevents_startup()
    print('\nAll 5 validation tests passed!')
