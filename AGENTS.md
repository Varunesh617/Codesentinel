# CodeSentinel Development Guide

This document contains important information for developers working on CodeSentinel.

## Project Overview

CodeSentinel is a security vulnerability scanner that analyzes code for security issues, code quality problems, and architectural concerns. It supports multiple programming languages and provides automated fix suggestions.

## Key Architectural Components

### Scanners
- **Scanner** (`codesentinel/scanners/scanner.py`): Main scanning orchestration
- **FileWalker** (`codesentinel/scanners/walker.py`): File discovery and traversal
- **Discovery** (`codesentinel/scanners/discovery.py`): Language and framework detection

### Analyzers
- **SecurityAnalyzer** (`codesentinel/analyzers/security.py`): Security vulnerability detection
- **QualityAnalyzer** (`codesentinel/analyzers/quality.py`): Code quality analysis
- **ArchitectureAnalyzer** (`codesentinel/analyzers/architecture.py`): Architectural pattern detection
- **SecretDetector** (`codesentinel/analyzers/secrets.py`): Secret detection
- **IacAnalyzer** (`codesentinel/analyzers/iac.py`): Infrastructure as Code analysis

### Fix Engine
- **FixEngine** (`codesentinel/fix/engine.py`): Automated fix generation and application
- **FixCache** (`codesentinel/fix/cache.py`): Caching for fix suggestions
- **FixValidation** (`codesentinel/fix/validation.py`): Fix validation logic

### Training Pipeline
- **Trainer** (`codesentinel/training/trainer.py`): End-to-end training orchestration
- **CommitCollector** (`codesentinel/training/collector.py`): GitHub commit collection with concurrent processing
- **DiffAnalyzer** (`codesentinel/training/diff_analyzer.py`): Diff hunk analysis
- **PatternExtractor** (`codesentinel/training/pattern_extractor.py`): Pattern mining from diffs
- **RuleGenerator** (`codesentinel/training/rule_generator.py`): Detector code generation
- **RuleValidator** (`codesentinel/training/validator.py`): Pattern validation with metrics
- **TrainingMetrics** (`codesentinel/training/metrics.py`): Comprehensive metrics collection
- **Repository** (`codesentinel/training/repository.py`): Curated list of 100+ vulnerable repos

### Models
- **Finding** (`codesentinel/models/finding.py`): Vulnerability finding model
- **Config** (`codesentinel/models/config.py`): Configuration models with validation

## Build and Test Commands

### Running Tests
```bash
# Run all tests
python -m pytest tests/

# Run specific test file
python -m pytest tests/test_security.py

# Run with coverage
python -m pytest tests/ --cov=codesentinel --cov-report=html
```

### Building the Package
```bash
# Build the package
python -m build

# Install in development mode
pip install -e .
```

### Running the Scanner
```bash
# Basic scan
codesentinel scan /path/to/project

# Scan with specific severity
codesentinel scan /path/to/project --severity high

# Enable fixes
codesentinel scan /path/to/project --fix
```

### Running the Training Pipeline
```bash
# Run training with default settings (100 repos, 5 concurrent)
python -m codesentinel.training.trainer

# Run with custom configuration
python -m codesentinel.training.trainer --max-repos 50 --concurrent-repos 3

# Resume from checkpoint
python -m codesentinel.training.trainer --resume
```

## Code Conventions

### Error Handling
- Use custom exceptions from `codesentinel.exceptions` for all error conditions
- Never use bare `except:` clauses - always specify exception types
- Use proper exception chaining with `raise ... from e`
- Log errors with appropriate context using the logger

### File I/O
- Always use utilities from `codesentinel.utils.file_io` for file operations
- These provide proper error handling and memory management
- Functions include: `read_text_safely`, `read_lines_safely`, `write_text_safely`

### Type Safety
- Use Pydantic field validators for runtime validation
- Add type hints to all function signatures
- Use `Optional[T]` for nullable types
- Validate configuration values at initialization

### Testing
- Write tests for all new functionality
- Include edge cases and error conditions
- Use pytest fixtures for common test setup
- Test custom exceptions and validation logic

## Performance Considerations

### Memory Management
- Use efficient file I/O with size limits
- Process files in streams when possible
- Cache expensive operations appropriately
- Clean up resources in finally blocks

### Concurrency
- Use ThreadPoolExecutor for parallel file analysis
- Limit thread count based on system resources (default: 4)
- Avoid sharing mutable state between threads
- Use proper synchronization when needed

## Adding New Security Detectors

1. Create a new detector class inheriting from `SecurityDetector`
2. Implement `analyze_line` and/or `analyze_file` methods
3. Add patterns to detect in the constructor
4. Register the detector in the appropriate analyzer
5. Add tests for the new detector

## Adding Support for New Languages

1. Add language mapping to `LANGUAGE_MAP` in `discovery.py`
2. Create a parser class inheriting from `BaseParser`
3. Implement required parsing methods
4. Add the parser to the parser map in `scanner.py`
5. Test with sample files in the new language

## Training Pipeline Configuration

The training pipeline supports the following configuration options in `TrainingConfig`:

- `max_repos`: Maximum number of repositories to process (default: 100)
- `max_commits_per_repo`: Maximum commits per repository (default: 50)
- `concurrent_repos`: Number of repos to process concurrently (default: 5)
- `batch_size`: Number of repos per batch for concurrent processing (default: 10)
- `save_intermediate`: Save intermediate results for debugging (default: True)
- `enable_progress`: Show detailed progress output (default: True)
- `resume`: Resume from checkpoint (default: False)
- `checkpoint_file`: Path to checkpoint file (default: ".training_checkpoint.json")

The repository list in `repository.py` contains 100+ curated repositories across:
- Python: 25 repos
- JavaScript/TypeScript: 25 repos
- Go: 15 repos
- Java: 15 repos
- Rust: 10 repos
- Other (PHP, Ruby, C#): 10 repos

## Debugging Tips

### Enable Debug Logging
```bash
codesentinel scan /path/to/project --debug
```

### Check Cache
Cache files are stored in `.codesentinel_cache/` by default. Clear cache if needed:
```bash
rm -rf .codesentinel_cache/
```

### Profile Performance
```python
import cProfile
import pstats

profiler = cProfile.Profile()
profiler.enable()
# Run scanner
profiler.disable()
stats = pstats.Stats(profiler)
stats.sort_stats('cumulative').print_stats(20)
```

## Common Issues

### Import Errors
- Ensure all dependencies are installed: `pip install -e ".[all]"`
- Check that the package is installed in development mode

### File Permission Errors
- Ensure the scanner has read access to all files
- Check file system permissions on the target directory

### Memory Issues on Large Projects
- Use `--max-file-size` to limit file processing
- Reduce thread count with `--threads`
- Use incremental mode with `--incremental`

## Contributing

When contributing to CodeSentinel:
1. Follow the existing code style and conventions
2. Add tests for all new functionality
3. Update documentation as needed
4. Ensure all tests pass before submitting
5. Use descriptive commit messages

## Resources

- Pydantic Documentation: https://docs.pydantic.dev/
- Rich Documentation: https://rich.readthedocs.io/
- Typer Documentation: https://typer.tiangolo.com/
