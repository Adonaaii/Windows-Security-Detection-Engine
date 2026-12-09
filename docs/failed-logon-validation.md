# Failed-logon correlation evidence

[AttackCorrelation.ps1](../scripts/AttackCorrelation.ps1) reads the latest 100 Windows Security events with ID 4625. It groups events by target username and raises an alert when at least five failures for the same username fall within an inclusive, rolling 60-second window.

## Recorded lab run

The [PowerShell screenshot](../screenshots/AttackCorrelation.png) shows the script reporting “No account reached 5 failed logons within 60 seconds.” The capture shows the no-alert output. The underlying event count and timestamps are unavailable, so the count in this run is unknown.

## Threshold checks to run

Use synthetic Windows event fixtures with ID 4625, a single lab username and timestamps relative to the first event. Run each case independently through the correlation script with the event query supplying only the listed fixtures.

| Case | Failure timestamps in seconds | Expected output | Execution |
| --- | --- | --- | --- |
| Below threshold | 0, 10, 20, 30 | No account reached five failures | Pending |
| At threshold | 0, 10, 20, 30, 60 | High risk alert with five failed logons | Pending |
| Outside the window | 0, 10, 20, 30, 61 | No account reached five failures | Pending |

## Triage an alert

Check the target account, logon type, source address and failure reason in the original events. Look for a scheduled task or service using stale credentials and check whether a successful logon followed the failures. The threshold identifies activity for investigation. The query limit also means older failures may fall outside the events retrieved on a busy host.
