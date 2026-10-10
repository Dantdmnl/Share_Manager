# Changelog

All notable changes to this project will be documented in this file.

The format is based on Keep a Changelog, and this project adheres to Semantic Versioning.

## [Unreleased]

### Added
- Windows PowerShell 5.1 CI for syntax, analyzer errors, regressions, AutoMap/launcher scenarios, and offline GUI smoke tests, using pinned Pester and analyzer dependencies. Preserve test logs and an NUnit XML report as artifacts; retain the separate SARIF scan and add manual workflow dispatch.

### Changed
- Document function-scoped analyzer exceptions for the native `net use` and `cmdkey` argument wrappers, allowing CI to reject analyzer errors without changing credential handling.

## [2.6.0] - 2026-09-29

### Added
- GUI first setup can review, edit, and remove saved shares before an explicit **Finish Setup** action. Preferences are directly accessible, including startup mode and theme.
- CLI Manage Shares has a keyboard picker with focus, search, details, multi-selection, and bulk actions; a typed menu remains available with `:`.
- Grouped CLI help and readable commands with unique prefixes, including `status`, `edit`, `remove`, `filter`, `batch`, and `back`.

### Changed
- First setup tracks completion separately from share count. Cancelling or closing setup keeps saved shares and resumes next launch; an intentionally empty setup does not repeat. New GUI setups default to the Modern theme.
- CLI Add Share validates malformed server addresses before review and confirms suggested corrections. Review says when a password prompt follows; cancelling that prompt returns to review without losing entries.
- CLI menus use shorter, context-sensitive actions. Manage Shares shows selection actions only when appropriate, confirms bulk targets, and keeps disabled shares out of Connect actions. The empty-state tip now reads "Try adding a network share to get started!".
- Classic and Modern visual styles apply between setup dialogs and before the main GUI. A dedicated PowerShell console is hidden instead of minimized when GUI mode opens; shared terminals remain visible.

### Fixed
- GUI setup no longer finishes after the first added or restored share. Failed or cancelled Add/Restore operations return to setup, and failed preference saves do not report completion.
- CLI Add Share does not claim an unverified mapping is connected, and password cancellation does not save an incomplete share.

## [2.5.2] - 2026-09-28

### Added
- Include updater-generated rollback backups beside the running script in startup cleanup and manual previews. Retain the newest two and all backups under 90 days old; preserve manual backups and backups belonging to other scripts. Never clean during update installation.
- Automatic old-log cleanup at normal Share Manager startup, retaining two archives per log stream and 90 days of archives. Preserve active data, credentials, backups, unknown files, and linked files/directories. Cleanup failures do not block startup. `-CleanupData` remains preview-only; `-CleanupData -ApplyCleanup` applies manually.

### Fixed
- Regression runner invoked from PowerShell 7 now delegates to Windows PowerShell 5.1 and reports its host, avoiding false failures in Pester 3.4 exception assertions. Custom test paths and child exit codes are preserved.

## [2.5.1] - 2026-09-28

### Changed
- Add General, Home, Work, Backups, Media, and Projects category suggestions to GUI share editors and CLI Edit, preserving custom categories and keeping unused suggestions out of filters.
- Replace GUI Edit's password checkbox with a direct Change password action. Credential changes are saved separately from share settings.
- CLI Edit handles credential changes immediately at the username step. Explicit password changes only require shared-impact confirmation when other shares use that username.
- Ordinary GUI/CLI share edits retain usable credentials without prompting. CLI Edit offers `/password`; GUI Edit offers Change password. Explicit replacement still confirms affected shares, and missing credentials still trigger capture.
- GUI and CLI Add/Edit share workflows now reuse or save credentials before saving the share. GUI username fields offer saved credentials; CLI lists saved usernames. Password replacement identifies linked shares and requires an explicit choice. The credential storage format is unchanged.
- Credential-save errors now stop the new workflow; CLI edits use a detached share object so cancelled edits do not mutate cached share fields.

### Fixed
- Empty CLI password-replacement input keeps the saved credential and continues the share edit instead of cancelling it; missing credentials still require a password.
- GUI Add/Edit share dialogs trim pasted whitespace and surrounding quotes, consistently validate complete UNC paths, and ask before correcting an accidental backtick/separator before the server name. Backticks inside share and folder names are preserved.
- Stop first-time setup if preferences cannot be saved instead of reporting success. Treat configuration write, backup, and replacement errors as terminating failures, and correct GUI import counts for updated versus skipped shares.
- AutoMap uses explicit persistent `net use` directly after successfully preparing the bare-server credential, avoiding a redundant `New-SmbMapping -SaveCredentials` attempt. Native credential saving remains available when preparation fails.
- Remove the AutoMap adapter/Internet preflight that incorrectly aborted on a networked VM. Attempt each configured share directly using mapping timeouts and retries; missing or malformed configuration now returns a failure exit code.
- When bare-server credential preparation fails, AutoMap attempts `New-SmbMapping -SaveCredentials` where available, retaining explicit `net use` as the fallback for older systems or rejected native credential saving.
- Credential decryption failures now stop that share's mapping attempt instead of silently using the Windows sign-in identity.
- Inspect red-X mappings before deleting them. Skip a mapping to a different SMB target instead of removing it.
- Require a bounded, literal drive-root access check before reporting a new or repaired mapping as successful. Return a failing process exit code when mappings fail.
- Use the built-in Windows PowerShell host consistently for logon mapping.
- Reconnect matching mappings in place first, with three bounded attempts and 30-second retry delays. Stop on recognized authentication or session conflicts rather than repeatedly submitting rejected credentials.
- Permit only one AutoMap run per session and reject elevated execution. Protect occupied drive letters, duplicate configuration, unrelated mappings, and mappings with open files.
- Preserve the remembered drive profile during a necessary stale-mapping reset; never force-close files or disconnect every server session.
- Simplify CMD launcher quoting and propagate failures instead of reporting unsuccessful mapping runs as successful.

### Diagnostics
- Keep AutoMap DEBUG details in the structured events file only, leaving the normal text log focused on progress and actionable failures. Correct bare-server credential matching to avoid false preparation warnings and unnecessary native mapping attempts.
- Log individual credential-target failures and recovered SMB fallback details at DEBUG; retain warnings for failed server credential preparation and mapping failures.
- Correct single-share enabled/disabled counts in Windows PowerShell 5.1 and include a password-redacted SMB fallback reason and exception type.
- Show a versioned AutoMap console banner, background retry guidance, the log location, and completion/failure messages without pausing unattended sign-in.
- Log the mapping backend, SMB credential-save result, fallback error code, elevation, and session ID.
- Add executable tests of generated AutoMap functions, isolated PowerShell 5.1 startup processes, and real CMD launcher exit handling with special-character paths. User-provided Windows PowerShell 5.1 VM logs confirm first-attempt, access-verified mapping through explicit `net use`, with no warnings in the normal log.

### Documentation
- Document the unified credential workflow, immediate password changes, starter categories, UNC correction, and AutoMap logging. Identify screenshots as 2.5.0 while documenting the 2.5.1 release.

## [2.5.0] - 2026-09-27

### Added
- User-initiated updater: CLI `U` and GUI Help > Check for Updates, using the latest stable GitHub release.
- SHA-256, size, script identity, parser, and version validation before atomic script replacement, with a timestamped backup beside the script.
- Background update checks/downloads with a progress dialog in the GUI; installation requires confirmation and takes effect after restarting.

### Fixed
- Pass separate target, username, and password arguments to Credential Manager in both manual and generated AutoMap flows. PowerShell previously combined these into one argument.
- Remove the unsupported `Stop-Job -Force` parameter from UNC probing and mapping cleanup for Windows PowerShell 5.1 compatibility.
- Refresh persistent credentials even when the username is unchanged, so password changes are not skipped. Avoid deleting stored credentials before attempting to update them.
- Let CLI Disconnect All reach configured mappings even when every mapping appears disconnected or unavailable.
- Count only enabled, disconnected shares in the CLI Connect All summary; keep Disconnect All available for stale mappings and group Updates with View Log above Quit.
- Select a compatible Pester 3.4/4.x installation explicitly and fail validation if no tests run.
- Suppress the Windows console minimize call's stray `True` output and show helpful GUI launch guidance. Reuse the console interop type on repeated calls and skip minimization when no console is attached.

### Tests
- Isolate application startup inside Pester's temporary directory so regression tests do not rotate the user's application logs.
- Exercise credential argument boundaries and timed-out mapping job cleanup.
- Cover updater rejection and backup paths, changed local files, declined installations, CLI dispatch, and credential-store failures without blocking explicit mapping credentials.

### Documentation
- Update application and generated AutoMap version metadata to `2.5.0`.
- Document updater privacy, verification, backup/rollback behavior, and PowerShell 5.1 validation commands.
- Refresh CLI/GUI screenshots for `2.5.0` and publish release notes with validation scope.

## [2.4.0] - 2026-06-08

### Added
- **Persistent AutoMap repair path**
  - Detects red-X `Unavailable` SMB mappings and attempts a `New-SmbMapping` reconnect before falling back to timed `net use` remapping.
  - Prepares both `server` and `\\server` Credential Manager targets for persistent mappings to better match Windows Explorer credential lookup.
- **Credential diagnostics**
  - Adds diagnostics for same-server/multiple-username configuration risks.
  - AutoMap logs active same-server SMB session clues when Windows reports multiple-credential conflicts.
- **GUI/CLI operation feedback**
  - GUI manual and bulk connect/disconnect actions now show progress in the status bar.
  - CLI connect/disconnect flows now show per-share progress, target drive letters, timeout context, and clearer failure reasons.

### Changed
- **Mapping command boundaries**
  - Network mapping, `cmdkey`, and drive checks now use small wrapper functions so the risky Windows boundary is easier to test.
  - AutoMap now honors the configured `NetUseTimeoutSeconds` preference.
- **Connection detection**
  - Red-X `Unavailable` mappings are treated as disconnected.
  - `net use` output is used as a fallback when PowerShell provider state cannot see a mapping.
- **Default configuration handling**
  - Default configuration objects are created fresh to avoid shared mutable state during missing/corrupt config recovery.

### Fixed
- **First-time credential dialog**
  - `Ctrl+A` support now accepts ComboBox username fields as well as TextBox controls.
- **CLI Disconnect All**
  - Disconnect All now attempts configured drive letters directly and reports disconnected, not mapped, and failed results.
- **Persistent AutoMap credential cleanup**
  - SecureString plaintext extraction now always frees BSTR memory.

### Documentation
- Updated release documentation for version `2.4.0`.

## [2.3.1] - 2026-05-11

### Added
- **Configurable timeout preferences**
  - UNC probe timeout for offline detection fallback.
  - `net use` timeout to prevent hanging on slow or flaky networks.

### Changed
- **Offline detection fallback**
  - Uses a short UNC probe when ICMP is blocked to avoid false offline results.
- **Mapping diagnostics**
  - Raw `net use` output is captured in logs when mapping fails.

### Fixed
- **Mapping reliability regression**
  - Mapping now always uses the provided credentials (restores v2.2.0 behavior).
  - Removes cmdkey conflict aborts that blocked non-persistent mappings on some systems.

### Documentation
- Updated release documentation for version `2.3.1`.

## [2.3.0] - 2026-04-18

### Added
- **Grouped keyboard shortcut reference dialog (GUI)**
  - Help -> Keyboard Shortcuts now opens a structured dialog with grouped sections:
    - Navigation & Filters
    - Selection & Share Actions
    - Credentials
  - Improved readability and spacing versus the previous plain text popup.

### Changed
- **Keyboard shortcut behavior updated for expected Select All semantics**
  - `Ctrl+A` now selects all visible shares (or all text in the active text input).
  - `Ctrl+Shift+A` is now the Connect All shortcut.
- **CLI terminal presentation**
  - Added startup color enforcement so CLI flows use a black terminal background with readable foreground text.

### Fixed
- **Context action state instability in GUI**
  - Fixed delayed status-message timer behavior that could trigger a full list refresh and unexpectedly clear selection.
  - Connect/Disconnect actions no longer grey out after a short delay due to timer-driven refresh side effects.
- **Disabled-share action safety**
  - Connect/Disconnect actions are now blocked for disabled shares in context menu and double-click toggle paths.
  - Selection-state evaluation for Connect/Disconnect now consistently follows the primary selected share.

### Documentation
- Updated release documentation for version `2.3.0`.

## [2.2.0] - 2026-02-01

### Added - Organization & Search System ⭐ NEW
- **Favorites System**: Star your most-used shares for quick access
  - Angle brackets in status column: `<*>` (favorite connected), `< >` (favorite disconnected)
  - Right-click context menu: "* Toggle Favorite"
  - Filter checkbox to show favorites only
  - Persists across sessions in shares.json
- **Category Organization**: Group shares by Work, Personal, Projects, etc.
  - Category field in Add/Edit Share dialogs
  - Dropdown filter in GUI to view shares by category
  - Default category: "General"
  - Auto-populated from existing shares
- **Smart Search**: Real-time filtering as you type
  - Searches across: Name, Path, Drive Letter, Description
  - Search box with placeholder text in GUI
  - `Ctrl+F` keyboard shortcut to focus search
  - Case-insensitive matching
- **Multi-Criteria Filtering**: Combine search + category + favorites simultaneously
  - Status bar shows filtered count vs total shares
  - All filters work together for precise results

### Added - Analytics & History System ⭐ NEW
- **Connection History**: Track all connection attempts with timestamps
  - Every connection logged with ISO 8601 timestamps
  - Success and failure events recorded
  - Stored in structured JSONL log file
  - Query with `Get-LogEvents` tool
- **Usage Statistics**: View connection patterns per share
  - `LastConnected`: Timestamp of last successful connection
  - `ConnectionCount`: Total successful connections tracked
  - Displayed in ListView tooltips (hover over share)
  - Auto-incremented on each successful map
- **Error Tracking**: Last error message stored for troubleshooting
  - `LastError`: Most recent error message per share
  - Helps identify recurring connection issues
  - Visible in share properties and logs
- **Session-Based Logging**: Correlation across operations
  - Session IDs link operations in same script run
  - Correlation IDs connect multi-step operations
  - Query by session: `Get-LogEvents -SessionId <guid>`

### Added - Logging & Audit Trail
- **Comprehensive Audit Logging**: Complete operational trail at INFO level
  - Script startup with version, mode, and share count
  - Mode entry/exit (CLI/GUI) logging
  - Mode switching (CLI ↔ GUI) tracked
  - All share operations (add, update, remove) logged
  - All mapping operations (map, unmap) logged
  - Bulk operations logged with result counts (connect all, disconnect all, reconnect all)
  - AutoMap script installation/updates logged

### Added - CLI Improvements
- **UNC Path Auto-Correction**: Automatically adds `\\` prefix if missing
  - Example: `192.168.1.200\backup` → `\\192.168.1.200\backup`
  - Visual confirmation with green message
  - Same behavior as GUI for consistency
- **Read-ValidatedInput Helper**: Centralized input validation
  - Consistent validation across all CLI inputs
  - 3-attempt retry limit with quit option
  - User-friendly escape hatch ("Press Q to quit or any key to continue")
  - Used for share name, path, drive letter, and username inputs
- **Credential Prompting**: Interactive password entry when credentials missing
  - CLI Connect All now prompts for password if credentials not found
  - CLI Reconnect All prompts for missing credentials
  - Offers to save credentials after successful connection
  - Critical for restoring shares after importing credentials from another machine (DPAPI limitation)
- **Batch Operations Enhancements**:
  - Status indicators show [ENABLED] (green) or [DISABLED] (red) during selection
  - Cache refresh at menu start ensures fresh data
  - Fixed array wrapping bug preventing enable/disable operations
- **Status Command**: Shows organized view of share states
  - Groups by Connected, Disconnected, and Disabled
  - Displays counts for each category
  - Shows drive letters, names, and paths

### Added - GUI Improvements
- **Credential Prompting**: Interactive credential entry when missing
  - Context menu Connect now prompts for credentials if not found
  - Connect All button prompts for each share missing credentials
  - Uses Show-CredentialForm for consistent UX
  - Enables share connection after importing credentials from another machine
- **Keyboard Shortcuts**:
  - `Ctrl+N` for Add New Share - Quick access to add share dialog
  - `Ctrl+D` for Disconnect All - Quick access to bulk disconnection
  - Consistent keyboard-driven workflow for common operations
  - All shortcuts documented in tips dialog and README

### Changed - GDPR & Privacy (Log Level Filtering)
- **Personal Data Protection by Design**: 
  - Usernames, share paths, and computer names ONLY logged at DEBUG level
  - Default INFO level shows operations without personal identifiers
  - Log level filtering enforced in code (`$MANUAL_LOG_LEVEL = 'INFO'` default)
- **Log Level Changes for Better UX**:
  - Config saves: INFO → DEBUG (reduced log noise from 4+ messages per operation to 0)
  - Mapping success: DEBUG → INFO (better visibility: "Mapped G to \\192.168.1.2\backup")
  - Share add: DEBUG → INFO (audit trail: "Added new share: NAS")
  - Share update: DEBUG → INFO (audit trail: "Updated share: NAS")
  - Share remove: DEBUG → INFO (audit trail: "Removed share: NAS")
- **AutoMap Script Privacy**:
  - Removed username and computer name from environment logging
  - Only logs PowerShell version and edition
  - Personal data only at DEBUG if user explicitly enables it

### Fixed - Security & Critical Bugs
- **Cmdkey Password Handling**: Fixed special character password failures
  - Special characters (`&`, `%`, `!`, `^`, etc.) now properly escaped
  - Uses PowerShell call operator with argument array instead of direct string
  - Captures output for better debugging
  - Fixes "exit code: 1" errors when saving credentials
- **AutoMap Script ANSI Codes**: Removed PowerShell version detection
  - Was causing ANSI escape codes in CMD log file
  - Now logs only "Using shell: pwsh" or "Using shell: powershell"
  - Clean CMD log output
- **AutoMap Network Detection (Emergency Fix)**: Fixed false-negative network detection on multi-adapter systems
  - Issue: Systems with Ethernet + WiFi (one disconnected, one connected) incorrectly reported "no network connection"
  - Root cause: Only checked adapter Status='Up', didn't verify actual IP connectivity
  - Impact: AutoMap would abort prematurely, preventing share mapping at Windows logon
  - Solution: Enhanced Test-NetworkAvailable with robust multi-method detection:
    - Primary: Check for valid IPv4 addresses (excludes localhost/APIPA/WellKnown)
    - Secondary: Verify each physical adapter has Status='Up' AND valid IP configuration
    - Per-adapter validation: Loop through adapters checking individual IP configs
    - Fallback: Test-Connection to 8.8.8.8 if network cmdlets fail
  - Added retry logic with exponential backoff for slow WiFi connections:
    - 6 attempts over ~26 seconds maximum
    - Retry delays: 2s → 3s → 4.5s → 6.75s → 10s (capped at 10s)
    - Handles WiFi authentication and DHCP negotiation during Windows logon
    - Typical WiFi connection succeeds by attempt 2-3 (~3-5s wait)
  - Why not caught earlier: Single-adapter development environment with instant network didn't trigger the bug
  - Production verified: Network detection now works correctly on multi-adapter systems and slow WiFi
- **Batch Operations Array Bug**: Fixed enable/disable operations
  - Removed comma operator wrapping in Select-SharesInteractive return
  - Was causing "0 enabled" when shares were actually disabled
  - Fixed iteration to handle individual share indices correctly
- **Cache Staleness**: Fixed stale data in batch operations
  - Added Clear-ConfigCache at batch menu start
  - Ensures enabled/disabled status always fresh
- **PSScriptAnalyzer Warning**: Fixed $input variable conflict
  - Renamed to $userInput in Read-ValidatedInput helper
  - Avoids shadowing PowerShell automatic variable

### Changed - Import/Export UI
- **CLI Import Feedback**: Changed "Skipped: X duplicate(s)" to "Updated: X existing share(s)"
  - Matches GUI behavior (merge updates existing shares)
  - Cyan color for updated count
  - Clearer terminology

### Documentation
- Updated script header with v2.2.0 enhancements
- Updated GDPR-COMPLIANCE.md with detailed log level filtering information
- Updated README.md security section with cmdkey fix and log level details
- Updated CHANGELOG.md with accurate v2.2.0 changes from this session
- Fixed example dates (2025 → 2026)

### Backward Compatibility
- ✅ Automatic upgrade from v2.1.1
- ✅ Existing shares.json remains valid
- ✅ All existing features preserved
- ✅ Safe to rollback (extra logging doesn't affect data format)

## [2.1.1] - 2025-10-27

### Added
- **Drive label sync preference**: new SyncShareNameToDriveLabel (default: on). When enabled, mapped drive labels in Explorer are set to the share Name via MountPoints2 registry (_LabelFromReg). Safe, user-scope only, non-blocking on errors.
  - Available in CLI Preferences menu (option 4) and GUI Preferences dialog
- **Enhanced CLI edit share**: Edit-ShareCli now allows modifying all share properties:
  - Name, SharePath, DriveLetter, Username, Description, and Enabled status
  - Uses Update-ShareConfiguration for proper validation and auto-unmap logic
  - Prevents drive letter conflicts and validates input
- **CLI share filtering/search**: Filter shares by name, path, or drive letter in Manage Shares menu
  - Press 'F' to access filter with helpful examples (name, path, drive letter)
  - Shows "X of Y shares" when filter is active
  - Filter persists across operations until cleared
  - Improved prompts show current filter and clear instructions
- **CLI batch operations menu**: New 'X' option in Manage Shares for bulk operations:
  - Enable/Disable selected shares (interactive multi-select with checkboxes)
  - Enable/Disable all shares (with confirmation prompts)
  - Works with active filters for targeted batch operations
  - Interactive toggle interface with clear instructions and visual feedback
  - Shows bullet-list of affected shares after completion
  - **First-time setup**: Drive label sync preference is now included in CLI initial setup wizard

### Changed
- CLI Preferences menu now includes option 4 for drive label sync preference (menu option "Back" moved to 5)
- CLI share editing now provides full property access instead of limited name/description/enabled only
- Manage Shares menu now shows [DISABLED] indicator for disabled shares
- Batch operations respect active filters for scoped operations
- **Improved CLI menu clarity**: Better organized action lists with color coding (Cyan for common, Yellow for batch ops)
- **Enhanced interactive selection UX**: 
  - Step-by-step instructions displayed at top ("How to use")
  - Visual distinction between selected (green) and unselected (gray) items
  - Prevents accidental empty selection with validation message
  - Better error messages with specific guidance
- **Bulk operations cache handling**: Connect All, Disconnect All, and Reconnect All now force reload config to guarantee fresh data (eliminates potential timing issues when performing bulk operations immediately after adding shares)

### Fixed
- Add Share dialog now honors Enabled=false selection (no longer forcibly enabled on save)
- Auto-unmap previous drive when changing a share's drive letter (when UnmapOldMapping preference is enabled)
- CLI Preferences menu ensures SyncShareNameToDriveLabel exists on first run (backfills for older configs)

## [2.1.0] - 2025-10-26

### Added
- **Config caching system** for performance optimization:
  - Intelligent 5-second cache reduces disk I/O by 80-95%
  - `Get-CachedConfig` function with automatic expiration and force reload
  - `Clear-ConfigCache` function invalidates cache after saves
  - Detailed cache logging at DEBUG level (hits, misses, age tracking)
- **Preference helper functions** for cleaner code:
  - `Get-PreferenceValue` with null-safe access, type conversion, and default values
  - Eliminates 200+ lines of repetitive preference retrieval logic
- **Easy debug configuration**: `$MANUAL_LOG_LEVEL` variable at top of script (line 56) for quick DEBUG/INFO/WARN/ERROR switching
- **Enhanced bulk operation logging**:
  - Connect All and Disconnect All now log share names and counts
  - Detailed progress tracking for troubleshooting
  - Consistent message format between GUI operations
- **Structured logging system** with dual-output architecture:
  - Human-readable text logs (Share_Manager.log, LogonScript.log)
  - Machine-readable JSONL events (Share_Manager.events.jsonl, LogonScript.events.jsonl)
  - Log levels: DEBUG, INFO, WARN, ERROR with environment variable filtering (SM_LOG_LEVEL)
  - Categories: Config, Credentials, BackupRestore, Migration, Mapping, Log, Startup, AutoMap, Connection, GUI, ConfigCache
  - Session IDs and correlation IDs for tracking related operations
  - Automatic log rotation (30 days or 5MB threshold) for both text and JSONL logs
  - Message throttling to prevent log spam from repetitive operations
- **Enhanced log access**: "Open Log File" now offers three options (text log, JSONL events, logs folder) in both CLI and GUI
- **Log analysis tool (Get-LogEvents)**: Query and filter JSONL events by category, level, time range, or session ID
  - CLI: "L" menu option now includes "Query Events" submenu with interactive filtering
  - PowerShell: Use `Get-LogEvents -Category Mapping -Level ERROR -Last 10` for advanced queries
- **Credential backup/restore**:
  - Export credentials to timestamped backup files (DPAPI-encrypted, machine/user-specific)
  - Import credentials with Merge or Replace modes
  - CLI: New options in Credentials menu (K → 4/5)
  - GUI: Context menu on Credentials button with Export/Import options
- **Enhanced connection retry with exponential backoff**:
  - 3 attempts with 2s, 4s delays (previously fixed 5s delays)
  - Intelligent error classification: Authentication, PathNotFound, InvalidPath, MultipleConnections, DriveInUse, NetworkTimeout
  - Detailed error messages guide users to specific fixes
  - Applied to both main script and AutoMap startup script
- **Improved CLI prompts**: UNC path input now displays clear examples with multiple format options

### Changed
- **GDPR compliance enhancements**:
  - Usernames removed from INFO/WARN/ERROR logs (GDPR-compliant by default)
  - Usernames only appear in DEBUG logs (opt-in for troubleshooting)
  - Session IDs and correlation IDs enable diagnostics without exposing user identity
  - Updated GDPR-COMPLIANCE.md to document structured logging and privacy improvements
  - Script header includes GDPR compliance statement
- **Null-safe logging**: All count and name interpolations protected from empty values
- **GUI message consistency**: Connect All and Disconnect All now show matching detailed summaries with share names
- **Credential removal messages**: Single confirmation and success message (removed duplicate dialogs)
- **Persistent mapping optimizations** (performance):
  - Logon scripts only update when content changes (avoids unnecessary file writes)
  - Windows Credential Manager (cmdkey) only updates when username changes
  - Smart detection logs decisions at DEBUG level for transparency
  - Significantly reduces I/O operations during repeated map/unmap cycles
- All Write-ActionLog calls migrated to structured format with proper levels and categories
- AutoMap startup script enhanced with structured logging, rotation, and retry attempt tracking
- Config saves now skip writes when data is unchanged (reduces log noise)
- Credentials menu expanded from 4 to 6 options (added export/import)
- Regex pattern fix in cmdkey command for server extraction (now correctly handles \\\\server paths)
- **GUI/UX improvements**:
  - Theme preference: Classic (authentic v2.0.2 look) and Modern (pure native visual styles)
  - ListView headers clickable with bi-directional sorting (A–Z/Z–A; Yes/No; Connected/Disconnected)
  - Removed sort arrows to avoid cramped headers on short columns; behavior remains bi-directional
  - Fixed header text visibility on right-click via TextRenderer
  - Dynamic column sizing to eliminate horizontal scrollbar while filling available width
  - Restart flow on theme change now cleanly closes old window
  - Manual refresh button now explicitly clears cache for guaranteed fresh data

### Fixed
- Missing share names in Connect/Disconnect All logs (now properly displays all share names)
- Missing share counts in bulk operation start messages (now shows "2 enabled shares", "5 total shares")
- Duplicate credential removal success messages (consolidated to single message)
- Update-ShareList missing share count in DEBUG logs
- String interpolation issues with `${variable}` syntax replaced with explicit null-safe assignments
- Null reference error when SM_LOG_LEVEL environment variable is unset
- PSScriptAnalyzer warning about assigning to automatic variable $matches in test harness
- Cache invalidation timing for GUI operations (refresh button, bulk operations)

### Performance Improvements
- **80-95% reduction in configuration file reads** via intelligent caching
- Eliminated redundant Import-AllShares calls (17+ locations optimized)
- Cache serves data in sub-second timeframes during rapid operations
- Automatic cache expiration prevents stale data (5-second default)

### Documentation
- Added factory reset instructions to README.md (one-liner to remove all data)
- Enhanced validation test descriptions in README.md (now lists all 10 checks)
- Updated Security & Privacy section with GDPR compliance details
- Added "What's New" section highlighting performance improvements
- Updated CONTRIBUTING.md with cache system and GDPR guidelines

- **GUI/UX improvements**:
  - Theme preference: Classic (authentic v2.0.2 look) and Modern (pure native visual styles)
  - ListView headers clickable with bi-directional sorting (A–Z/Z–A; Yes/No; Connected/Disconnected)
  - Removed sort arrows to avoid cramped headers on short columns; behavior remains bi-directional
  - Fixed header text visibility on right-click via TextRenderer
  - Dynamic column sizing to eliminate horizontal scrollbar while filling available width
  - Restart flow on theme change now cleanly closes old window

### Fixed
- Null reference error when SM_LOG_LEVEL environment variable is unset
- PSScriptAnalyzer warning about assigning to automatic variable $matches in test harness

## [2.0.2] - 2025-10-24

### Added
- Smart defaults for Y/N prompts throughout CLI to improve workflow efficiency:
  - Credential save prompts default to `[Y]` (save by default)
  - Connection prompts default to `[Y]` (connect after adding/configuring)
  - Auto-unmap preference defaults to `[Y]` (recommended setting)
  - Persistent mapping defaults to `[N]` (conservative/safe default)
  - Reconnect All defaults to `[Y]` (typical action)
  - Disconnect All defaults to `[N]` (safety measure)
- Enhanced visual feedback with summary counters in status displays
- Contextual tip displayed on main menu when no shares are configured

### Improved
- Menu navigation: Preferences option 4 now returns directly to main menu
- Batch operation feedback: clearer result messages ("reconnected" vs "reset", "already connected" vs "skipped")
- Consistent "Press any key to continue..." prompts across all operations
- Visual separators and formatting for better readability in CLI
- Menu labels improved: "Backup/Restore" and "View Log" for clarity

### Fixed
- Eliminated duplicate "Press any key..." prompts after batch operations
- Status display now shows proper summary line with connected/total counts

## [2.0.1] - 2025-10-24

### Fixed
- Manage Shares menu: numeric selection and Edit/Remove lists now work reliably when only one share exists.
- Ensured all CLI share lists are treated as arrays to avoid null `.Count` on single-item results.
- Minor robustness improvements for CLI flows across different PowerShell environments.

### Housekeeping
- Bumped version to 2.0.1.

## [2.0.0] - 2025-10-24

Major upgrade from the 1.x line (e.g., v1.1.2 in `Old_Share_Manager.ps1`) to a modern, multi-share architecture with stronger security and improved UX.

### Breaking Changes
- Configuration format changed from single-share `config.json` to multi-share `shares.json`.
- Credential storage changed from AES-encrypted `cred.txt` + `key.bin` to DPAPI-protected `creds.json` (per-user, no key files).
- Some CLI/GUI menu items were renamed or reorganized. Notably, "Reset All" is now "Reconnect All".
- Legacy single-share functions and flows have been replaced with multi-share equivalents (for example, Preferences and Credentials menus now operate on multiple entries).

### Added
- Multi-share management: manage multiple network shares with separate credentials and batch operations (Connect All, Disconnect All, Reconnect All).
- Import/Export with Replace and Merge modes, including duplicate detection.
  - Duplicate rules: a share is considered a duplicate if either DriveLetter or SharePath matches an existing entry.
- Automatic credential prompt: if a referenced username does not exist yet, you will be prompted to create it (CLI and GUI).
- First-time setup improvements: offer to auto-connect shares after saving configuration.
- GUI keyboard and dialog UX improvements:
  - Ctrl+A selects all text in textboxes
  - Enter navigates to next field or triggers the default action (AcceptButton in Preferences)
  - Add/Edit Share dialogs include descriptive hints and examples
- Comprehensive validation script at `Debug/test_syntax.ps1`:
  - Legacy parser (syntax), AST parser (structure), function verb checks, PSScriptAnalyzer, and file encoding
  - Clear pass/fail summary, colorized output, and exit codes for CI use
- Repository PSScriptAnalyzer settings at `Debug/PSScriptAnalyzerSettings.psd1` with documented rule exclusions.

### Changed
- Security: moved from custom AES key files to Windows DPAPI; no separate key files required and encryption is bound to the user account.
- CLI: improved alignment and spacing; reduced redundant pauses; clearer menu labels.
- GUI: improved list and dialogs, real-time status feedback, and fewer redundant popups in backup/restore and credential saves.
- Development workflow: added analyzer settings and consolidated dev assets under `Debug/`.

### Fixed
- Credentials window "Shares Using" column now shows correct counts.
- Removed double pause prompts in backup/restore flow.
- Event handler closures explicitly capture variables (GetNewClosure) to avoid unexpected behavior.
- Variable interpolation corrected in strings (for example, using `${username}:` to avoid scope parsing issues).

## Migration Notes

**v2.1.1:**
- Config files from older versions (2.0.0, 2.1.0) are automatically upgraded in-memory to add new properties (e.g., Enabled, SyncShareNameToDriveLabel) on every load. No manual migration needed.

**v2.0.0:**
- On first run of v2.0.0, credentials are migrated from AES (`cred.txt`/`key.bin`) to DPAPI (`creds.json`) where applicable.
- Configuration moves from `config.json` (single-share) to `shares.json` (multi-share). Import your existing share into the new format, then use Import & Merge/Replace as needed.
- Exports never include credentials. You will be prompted to add missing credentials when they are referenced.
- If you had scripts relying on legacy function names or single-share assumptions, update them to use the new multi-share behavior.

### File Locations (v2)
- Configuration: `%APPDATA%\Share_Manager\shares.json`
- Credentials: `%APPDATA%\Share_Manager\creds.json` (DPAPI-encrypted)
- Logs: `%APPDATA%\Share_Manager\Share_Manager.log` (with rotation)
- Logon script (if persistent mapping enabled): `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\Share_Manager_AutoMap.ps1`

### Housekeeping
- Replaced Unicode symbols in developer test output with ASCII for broader console compatibility.
- Documentation refresh: updated `README.md` and `CONTRIBUTING.md` to reflect new workflows and testing.
