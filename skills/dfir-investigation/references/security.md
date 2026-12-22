# What changed and what protection remained?

Pick the relevant question and compare the earlier state, change and
last supported state. Keep the time basis and decisive export lines.

- **Account or privilege.** Start with identity mappings and audit
  events. Skip readers that expose credential values. Track a stable
  identifier through creation, enablement, group changes and use.
  Distinguish the actor from the affected account. Check what access
  succeeded after the change.
- **Detection or response.** Follow the same object from arrival through
  detection, action and action result. Check later activity or recovery.
  Separate an alert, a blocked attempt and confirmed execution.
- **Loss of visibility.** Check retention, dropped events, log clearing,
  clock changes and restart boundaries. Compare record order with times
  and an independent source. Name the affected interval and conclusions
  it weakens. A gap alone cannot identify a cause.

For a requested antivirus scan, use batches of extracted files. Record
the engine, signature date, files checked, detections, skips and errors.
Report parser or size limits as coverage gaps.
