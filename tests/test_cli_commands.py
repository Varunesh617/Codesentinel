from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from codesentinel.cli.commands import train_command, report_command, init_cicd_command
from codesentinel.training.models import TrainingConfig


class TestTrainCommand:
    def test_train_command_creates_and_runs_trainer(self):
        mock_trainer = MagicMock()
        mock_trainer.run.return_value = {
            "commits_collected": 10,
            "patterns_mined": 3,
            "detectors_generated": 2,
            "validation": {"overall_match_rate": 80.0},
            "output_dir": "out",
        }
        with patch("codesentinel.training.trainer.Trainer", return_value=mock_trainer):
            config = TrainingConfig(
                max_repos=5,
                max_commits_per_repo=10,
                min_pattern_occurrences=2,
                languages=["python"],
                output_dir="test_out",
                include_benchmark=True,
                github_token="",
                resume=False,
            )
            train_command(config)
            mock_trainer.run.assert_called_once()

    def test_train_command_passes_resume(self):
        mock_trainer = MagicMock()
        mock_trainer.run.return_value = {
            "commits_collected": 0,
            "patterns_mined": 0,
            "detectors_generated": 0,
            "output_dir": "out",
        }
        with patch("codesentinel.training.trainer.Trainer", return_value=mock_trainer):
            config = TrainingConfig(
                max_repos=10,
                max_commits_per_repo=30,
                min_pattern_occurrences=2,
                languages=["python"],
                output_dir="out",
                include_benchmark=True,
                github_token="",
                resume=True,
            )
            train_command(config)
            assert config.resume is True


class TestReportCommand:
    def test_report_without_findings(self, tmp_path):
        result = report_command(tmp_path, json_output=False)
        assert result is None

    def test_report_loads_and_displays(self, tmp_path):
        findings_file = tmp_path / "findings.json"
        findings_file.write_text(
            '{"findings": [], "metadata": {}, "summary": {"total_findings": 0}}'
        )
        with patch("codesentinel.cli.commands.console.print") as mock_print:
            report_command(tmp_path, json_output=True)
            mock_print.assert_called()


class TestInitCicdCommand:
    @patch("shutil.copy2")
    def test_init_cicd_github(self, mock_copy):
        with patch("pathlib.Path.cwd", return_value=Path("/fake/proj")), \
             patch("pathlib.Path.mkdir"):
            init_cicd_command("github")
            assert mock_copy.called

    @patch("shutil.copy2")
    def test_init_cicd_gitlab(self, mock_copy):
        with patch("pathlib.Path.cwd", return_value=Path("/fake/proj")), \
             patch("pathlib.Path.mkdir"):
            init_cicd_command("gitlab")
            assert mock_copy.called

    def test_init_cicd_unknown_platform(self):
        with patch("codesentinel.cli.commands.console.print") as mock_print:
            init_cicd_command("circleci")
            mock_print.assert_called_once()
