from app.services.application_aggregator import aggregate_application_metrics


def test_aggregate_application_metrics():
    processes = [
        {
            "application": "Visual Studio Code",
            "pid": 101,
            "process_name": "Code Helper",
            "download_bytes_per_second": 500,
            "upload_bytes_per_second": 200,
            "total_downloaded_bytes": 5000,
            "total_uploaded_bytes": 2000,
            "classification_confidence": "high",
        },
        {
            "application": "Visual Studio Code",
            "pid": 102,
            "process_name": "Code Helper Renderer",
            "download_bytes_per_second": 300,
            "upload_bytes_per_second": 100,
            "total_downloaded_bytes": 3000,
            "total_uploaded_bytes": 1000,
            "classification_confidence": "medium",
        },
        {
            "application": "Safari",
            "pid": 201,
            "process_name": "Safari",
            "download_bytes_per_second": 1000,
            "upload_bytes_per_second": 400,
            "total_downloaded_bytes": 10000,
            "total_uploaded_bytes": 4000,
            "classification_confidence": "high",
        },
    ]

    result = aggregate_application_metrics(processes)

    assert len(result) == 2

    vscode = next(
        app for app in result
        if app["application"] == "Visual Studio Code"
    )

    assert vscode["process_count"] == 2
    assert vscode["download_bytes_per_second"] == 800
    assert vscode["upload_bytes_per_second"] == 300
    assert vscode["total_downloaded_bytes"] == 8000
    assert vscode["total_uploaded_bytes"] == 3000
    assert vscode["classification_confidence"] == "medium"
    assert len(vscode["processes"]) == 2


def test_empty_process_list():
    assert aggregate_application_metrics([]) == []
