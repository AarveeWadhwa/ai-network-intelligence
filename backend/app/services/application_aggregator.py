from collections import defaultdict


def aggregate_application_metrics(process_metrics):

    applications = defaultdict(lambda: {
        "application": None,
        "download_bytes_per_second": 0.0,
        "upload_bytes_per_second": 0.0,
        "total_downloaded_bytes": 0,
        "total_uploaded_bytes": 0,
        "process_count": 0,
        "processes": [],
        "classification_confidence": "high"
    })

    for process in process_metrics:

        app_name = process["application"]

        app = applications[app_name]

        app["application"] = app_name

        app["download_bytes_per_second"] += (
            process["download_bytes_per_second"]
        )

        app["upload_bytes_per_second"] += (
            process["upload_bytes_per_second"]
        )

        app["total_downloaded_bytes"] += (
            process["total_downloaded_bytes"]
        )

        app["total_uploaded_bytes"] += (
            process["total_uploaded_bytes"]
        )

        app["process_count"] += 1

        app["processes"].append({
            "pid": process["pid"],
            "process_name": process["process_name"],
            "download_bytes_per_second": (
                process["download_bytes_per_second"]
            ),
            "upload_bytes_per_second": (
                process["upload_bytes_per_second"]
            )
        })

        if process["classification_confidence"] == "low":
            app["classification_confidence"] = "low"

        elif (
            process["classification_confidence"] == "medium"
            and app["classification_confidence"] == "high"
        ):
            app["classification_confidence"] = "medium"

    return [
        {
            **app,
            "download_bytes_per_second": round(
                app["download_bytes_per_second"], 2
            ),
            "upload_bytes_per_second": round(
                app["upload_bytes_per_second"], 2
            )
        }
        for app in applications.values()
    ]