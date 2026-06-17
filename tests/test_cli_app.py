from pathlib import Path
from unittest.mock import patch

from typer.testing import CliRunner

from codesentinel.cli.app import app

runner = CliRunner()


class TestAppStructure:
    def test_app_name_and_help(self):
        result = runner.invoke(app, ["--help"])
        assert result.exit_code == 0
        assert "codesentinel" in result.output
        assert "scan" in result.output
        assert "report" in result.output
        assert "train" in result.output
        assert "fix" in result.output

    def test_scan_command_registered(self):
        result = runner.invoke(app, ["scan", "--help"])
        assert result.exit_code == 0
        assert "Scan a repository" in result.output

    def test_report_command_registered(self):
        result = runner.invoke(app, ["report", "--help"])
        assert result.exit_code == 0
        assert "Generate reports" in result.output

    def test_train_command_registered(self):
        result = runner.invoke(app, ["train", "--help"])
        assert result.exit_code == 0
        assert "Train CodeSentinel" in result.output
        assert "--resume" in result.output

    def test_fix_command_registered(self):
        result = runner.invoke(app, ["fix", "--help"])
        assert result.exit_code == 0

    def test_serve_command_registered(self):
        result = runner.invoke(app, ["serve", "--help"])
        assert result.exit_code == 0

    def test_all_commands_listed(self):
        result = runner.invoke(app, ["--help"])
        for cmd in ["scan", "report", "watch", "baseline", "export",
                     "fix", "serve", "init", "clear-cache", "train",
                     "upload-sarif", "init-cicd"]:
            assert cmd in result.output, f"Command {cmd} not in help"


class TestScanCommand:
    def test_scan_calls_scan_command(self):
        with patch("codesentinel.cli.app.scan_command") as mock:
            result = runner.invoke(app, ["scan", "."])
            assert result.exit_code == 0
            mock.assert_called_once()
            config = mock.call_args[0][0]
            assert str(config.path) == "."

    def test_scan_passes_exclude(self):
        with patch("codesentinel.cli.app.scan_command") as mock:
            runner.invoke(app, ["scan", ".", "--exclude", "tests", "--exclude", "node_modules"])
            config = mock.call_args[0][0]
            assert "tests" in config.exclude
            assert "node_modules" in config.exclude

    def test_scan_passes_fix_flag(self):
        with patch("codesentinel.cli.app.scan_command") as mock:
            runner.invoke(app, ["scan", ".", "--fix"])
            assert mock.call_args[0][0].fix is True

    def test_scan_passes_severity(self):
        with patch("codesentinel.cli.app.scan_command") as mock:
            runner.invoke(app, ["scan", ".", "--severity", "high"])
            assert mock.call_args[0][0].severity == "high"

    def test_scan_passes_json(self):
        with patch("codesentinel.cli.app.scan_command") as mock:
            runner.invoke(app, ["scan", ".", "--json"])
            assert mock.call_args[0][0].json_output is True

    def test_scan_passes_strict(self):
        with patch("codesentinel.cli.app.scan_command") as mock:
            runner.invoke(app, ["scan", ".", "--strict"])
            assert mock.call_args[0][0].strict is True


class TestTrainCommand:
    def test_train_calls_train_command(self):
        with patch("codesentinel.cli.app.train_command") as mock:
            result = runner.invoke(app, ["train"])
            assert result.exit_code == 0
            mock.assert_called_once()

    def test_train_passes_resume_flag(self):
        with patch("codesentinel.cli.app.train_command") as mock:
            runner.invoke(app, ["train", "--resume"])
            config = mock.call_args[0][0]
            assert config.resume is True

    def test_train_default_resume_false(self):
        with patch("codesentinel.cli.app.train_command") as mock:
            runner.invoke(app, ["train"])
            config = mock.call_args[0][0]
            assert config.resume is False

    def test_train_passes_max_repos(self):
        with patch("codesentinel.cli.app.train_command") as mock:
            runner.invoke(app, ["train", "-r", "20"])
            assert mock.call_args[0][0].max_repos == 20

    def test_train_passes_max_commits(self):
        with patch("codesentinel.cli.app.train_command") as mock:
            runner.invoke(app, ["train", "-c", "50"])
            assert mock.call_args[0][0].max_commits_per_repo == 50

    def test_train_passes_languages(self):
        with patch("codesentinel.cli.app.train_command") as mock:
            runner.invoke(app, ["train", "-l", "python,go"])
            assert mock.call_args[0][0].languages == ["python", "go"]

    def test_train_passes_output(self):
        with patch("codesentinel.cli.app.train_command") as mock:
            runner.invoke(app, ["train", "-o", "my_output"])
            assert mock.call_args[0][0].output_dir == "my_output"

    def test_train_passes_github_token(self):
        with patch("codesentinel.cli.app.train_command") as mock:
            runner.invoke(app, ["train", "--github-token", "ghp_xxx"])
            assert mock.call_args[0][0].github_token == "ghp_xxx"

    def test_train_no_benchmark(self):
        with patch("codesentinel.cli.app.train_command") as mock:
            runner.invoke(app, ["train", "--no-benchmark"])
            assert mock.call_args[0][0].include_benchmark is False

    def test_train_min_occurrences(self):
        with patch("codesentinel.cli.app.train_command") as mock:
            runner.invoke(app, ["train", "-m", "3"])
            assert mock.call_args[0][0].min_pattern_occurrences == 3


class TestReportCommand:
    def test_report_calls_report_command(self):
        with patch("codesentinel.cli.app.report_command") as mock:
            result = runner.invoke(app, ["report"])
            assert result.exit_code == 0
            mock.assert_called_once()

    def test_report_passes_dir(self):
        with patch("codesentinel.cli.app.report_command") as mock:
            runner.invoke(app, ["report", "-o", "my_reports"])
            assert mock.call_args[0][0] == Path("my_reports")


class TestFixCommand:
    def test_fix_command_registered_with_help(self):
        result = runner.invoke(app, ["fix", "--help"])
        assert result.exit_code == 0
        assert "Apply fixes" in result.output


class TestClearCache:
    def test_clear_cache_registered(self):
        result = runner.invoke(app, ["clear-cache", "--help"])
        assert result.exit_code == 0
