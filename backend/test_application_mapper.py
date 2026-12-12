from unittest.mock import patch, MagicMock

from app.services.application_mapper import classify_process


@patch("app.services.application_mapper.psutil.Process")
def test_classify_visual_studio_code(mock_process):
    process = MagicMock()
    process.name.return_value = "Code Helper"
    process.exe.return_value = (
        "/Applications/Visual Studio Code.app/Contents/MacOS/Electron"
    )
    process.cmdline.return_value = []
    mock_process.return_value = process

    result = classify_process(101)

    assert result["application"] == "Visual Studio Code"
    assert result["pid"] == 101
    assert result["confidence"] == "high"


@patch("app.services.application_mapper.psutil.Process")
def test_classify_unknown_process(mock_process):
    process = MagicMock()
    process.name.return_value = "unknown"
    process.exe.return_value = "/opt/example/unknown"
    process.cmdline.return_value = []
    mock_process.return_value = process

    result = classify_process(202)

    assert result["application"] == "Other / Unattributed"
    assert result["confidence"] == "low"


@patch(
    "app.services.application_mapper.psutil.Process",
    side_effect=__import__("psutil").NoSuchProcess(303),
)
def test_missing_process_returns_none(mock_process):
    assert classify_process(303) is None
