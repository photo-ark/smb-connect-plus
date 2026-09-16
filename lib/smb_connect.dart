// Modified for smb_connect_plus by PhotoArk contributors; see CHANGES.md.
// SPDX-FileCopyrightText: 2025-2026 Open Mobile Platform LLC <community@omp.ru>
// SPDX-License-Identifier: Apache-2.0

/// Compatibility public entry point matching the upstream package filename.
library smb_connect_plus;

export 'src/dialect_version.dart' show DialectVersion;
export 'src/connect/smb_connect.dart' show ForceProtocol, SmbConnect;
export 'src/connect/smb_file.dart' show SmbFile;
export 'src/exceptions.dart'
    show SmbAuthException, SmbConnectException, SmbException;
