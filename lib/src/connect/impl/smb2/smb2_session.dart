// Modified for smb_connect_plus by PhotoArk contributors; see CHANGES.md.
// SPDX-FileCopyrightText: 2025-2026 Open Mobile Platform LLC <community@omp.ru>
// SPDX-License-Identifier: Apache-2.0

import 'dart:typed_data';
import 'package:smb_connect_plus/src/configuration.dart';
import 'package:smb_connect_plus/src/connect/impl/smb2/nego/smb2_negotiate_response.dart';
import 'package:smb_connect_plus/src/connect/impl/smb2/session/smb2_logoff_request.dart';
import 'package:smb_connect_plus/src/connect/impl/smb2/session/smb2_session_setup_request.dart';
import 'package:smb_connect_plus/src/connect/impl/smb2/session/smb2_session_setup_response.dart';
import 'package:smb_connect_plus/src/connect/impl/smb2/smb2_constants.dart';
import 'package:smb_connect_plus/src/connect/impl/smb2/smb2_signing_digest.dart';
import 'package:smb_connect_plus/src/connect/impl/smb2/smb3_key_derivation.dart';
import 'package:smb_connect_plus/src/connect/smb_session.dart';
import 'package:smb_connect_plus/src/dialect_version.dart';
import 'package:smb_connect_plus/src/exceptions.dart';
import 'package:smb_connect_plus/src/smb/request_param.dart';
import 'package:smb_connect_plus/src/smb/ssp_context.dart';
import 'package:smb_connect_plus/src/utils/extensions.dart';

class Smb2Session extends SmbSession {
  Smb2Session(super.config, super.transport, [super.credentials]);

  @override
  Future close() async {
    Smb2LogoffRequest logoffReq = Smb2LogoffRequest(config);
    prepareRequest(logoffReq);
    await transport.sendrecv(logoffReq);
  }

  @override
  Future<bool> setup() async {
    var res = await transport.ensureConnected();
    if (!res) {
      if (config.debugPrint) {
        print("Can't connect!");
      }
      return false;
    }
    var negoResp = transport.getNegotiatedResponse()! as Smb2NegotiateResponse;
    DialectVersion? dialectVersion = negoResp.getSelectedDialect();

    bool serverSupportsEncryption = negoResp.supportsEncryption;
    if (!serverSupportsEncryption) print("No encryption!!");

    var token = negoResp.securityBuffer;
    int securityMode;
    if (config.requireEncryption && serverSupportsEncryption) {
      securityMode = Smb2Constants.SMB2_NEGOTIATE_SIGNING_REQUIRED |
          Smb2Constants.SMB2_NEGOTIATE_SIGNING_ENABLED;
    } else {
      securityMode = ((negoResp.securityMode &
                      Smb2Constants.SMB2_NEGOTIATE_SIGNING_REQUIRED) !=
                  0) ||
              transport.isSigningEnforced()
          ? Smb2Constants.SMB2_NEGOTIATE_SIGNING_REQUIRED
          : Smb2Constants.SMB2_NEGOTIATE_SIGNING_ENABLED;
    }
    bool anonymous = credentials.isAnonymous();

    String? tdomain;
    SSPContext ctx = createContext(tdomain, negoResp, !anonymous);

    token = createToken(ctx, token!);

    var request1 = Smb2SessionSetupRequest(
        config, securityMode, negoResp.commonCapabilities, 0, token,
        retainPayload: true, credit: 512);
    // request1.setRetainPayload();
    // request1.credit = 512;
    Smb2SessionSetupResponse response1 = await transport
        .sendrecv(request1, params: {RequestParam.RETAIN_PAYLOAD});
    // sessId = response.getSessionId();

    Uint8List sessionSetupBuffer = transport.getBufferCache().getBuffer();
    int size = 0;
    if (dialectVersion == DialectVersion.SMB311) {
      size = request1.encode(sessionSetupBuffer, 0);

      transport.updatePreauthHash(sessionSetupBuffer, size);

      Uint8List? respPayload = response1.rawPayload;

      if (respPayload == null) {
        throw SmbAuthException("Missing data: raw payload for response");
      }

      transport.updatePreauthHash(respPayload, respPayload.length);
    }

    if (config.debugPrint) {
      print("SessionId: ${response1.sessionId}");
    }
    token = response1.blob;

    if (config.debugPrint) {
      print("Smb session token1: ${token?.toHexString()}");
    }

    token = createToken(ctx, token!);
    if (config.debugPrint) {
      print("Smb session createToken1: ${token?.toHexString()}");
    }
    var request2 = Smb2SessionSetupRequest(
        config, securityMode, negoResp.commonCapabilities, 0, token,
        credit: 512, retainPayload: true);
    // request2.credit = 512;
    request2.setSessionId(response1.sessionId);
    // request2.setRetainPayload();
    Smb2SessionSetupResponse response2 = await transport
        .sendrecv(request2, params: {RequestParam.RETAIN_PAYLOAD});

    token = response2.blob;
    if (config.debugPrint) {
      print("Smb session token2: ${token?.toHexString()}");
    }
    if (token == null) {
      final s = SmbException.getMessageByCode(response2.status);
      transport.getBufferCache().releaseBuffer(sessionSetupBuffer);
      throw SmbAuthException(s);
      // print(object)
      // throw SmbException("Signing enabled but no session key available");
      // return false;
    }

    if (dialectVersion == DialectVersion.SMB311) {
      size = request2.encode(sessionSetupBuffer, 0);
      transport.updatePreauthHash(sessionSetupBuffer, size);
    }

    token = createToken(ctx, token);
    if (config.debugPrint) {
      print("Smb session createToken2: ${token?.toHexString()}");
    }

    if (token == null && ctx.isEstablished()) {
      sessionId = response2.getSessionId();
      transport.sessionId = sessionId;

      Uint8List? signingKey = sessionKey = ctx.getSigningKey();
      if (config.debugPrint) {
        print(
            "Context is established SessionId=$sessionId (${sessionId.toRadixString(16)}), SessionKey=${sessionKey?.toHexString()}");
      }

      bool signed = response2.isSigned();
      if (!anonymous && (isSignatureSetupRequired() || signed)) {
        if (signingKey != null) {
          if (config.requireEncryption &&
              dialectVersion != null &&
              dialectVersion.atLeast(DialectVersion.SMB300)) {
            if (!serverSupportsEncryption) {
              transport.getBufferCache().releaseBuffer(sessionSetupBuffer);
              throw SmbException(
                  "Encryption is mandatory but server does not support it");
            }
          }

          Uint8List preauthIntegrityHash = transport.getPreauthIntegrityHash();

          if (dialectVersion != null &&
              dialectVersion.atLeast(DialectVersion.SMB300)) {
            Uint8List signingKey3 = Uint8List(0);
            Uint8List encryptionKey = Uint8List(0);
            Uint8List decryptionKey = Uint8List(0);
            final dialect = dialectVersion.dialect;
            final encryptionEnabled =
                config.requireEncryption || config.isEncrypted;

            if (dialectVersion.atLeast(DialectVersion.SMB311)) {
              signingKey3 = Smb3KeyDerivation.deriveSigningKey(
                  dialect, sessionKey!, preauthIntegrityHash);
              if (encryptionEnabled) {
                encryptionKey = Smb3KeyDerivation.deriveEncryptionKey(
                    dialect, sessionKey!, preauthIntegrityHash);
                decryptionKey = Smb3KeyDerivation.deriveDecryptionKey(
                    dialect, sessionKey!, preauthIntegrityHash);
              }
            } else {
              signingKey3 = Smb3KeyDerivation.deriveSigningKey(
                  dialect, sessionKey!, Smb3KeyDerivation.SIGNCONTEXT_300);
              if (encryptionEnabled) {
                encryptionKey = Smb3KeyDerivation.deriveEncryptionKey(
                    dialect, sessionKey!, Smb3KeyDerivation.ENCCONTEXT_300);
                decryptionKey = Smb3KeyDerivation.deriveDecryptionKey(
                    dialect, sessionKey!, Smb3KeyDerivation.DECCONTEXT_300);
              }
            }

            transport.decryptionKey = encryptionEnabled ? decryptionKey : null;
            transport.encryptionKey = encryptionEnabled ? encryptionKey : null;
            transport.signingKey = signingKey3;
            config.isEncrypted = encryptionEnabled;

            if (config.debugPrint) {
              print(encryptionEnabled
                  ? "Encryption enabled for SMB 3.0+"
                  : "Encryption disabled; SMB3 signing remains enabled");
            }
          } else {
            config.isEncrypted = false;
            if (config.debugPrint) {
              print(
                  "Encryption disabled (server didn't enable it or not SMB 3.0+)");
            }
          }

          Smb2SigningDigest dgst = Smb2SigningDigest(
              sessionKey!, negoResp.dialectRevision, preauthIntegrityHash);
          // verify the server signature here, this is not done automatically as we don't set the
          // request digest
          // Ignore a missing signature for SMB < 3.0, as
          // - the specification does not clearly require that (it does for SMB3+)
          // - there seem to be server implementations (known: EMC Isilon) that do not sign the final
          // response
          if (dialectVersion?.atLeast(DialectVersion.SMB300) == true) {
            response2.setDigest(dgst);
            Uint8List? payload = response2.getRawPayload();
            if (payload == null ||
                !response2.verifySignature(payload, 0, payload.length,
                    preauthHash: preauthIntegrityHash)) {
              transport.getBufferCache().releaseBuffer(sessionSetupBuffer);
              throw SmbException("Signature validation failed");
            }
          }
          setDigest(dgst);
        } else if (Configuration.isSigningEnabled) {
          transport.getBufferCache().releaseBuffer(sessionSetupBuffer);
          throw SmbException("Signing enabled but no session key available");
        }
      }
      transport.getBufferCache().releaseBuffer(sessionSetupBuffer);
      return true;
    }
    transport.getBufferCache().releaseBuffer(sessionSetupBuffer);
    return false;
  }

  SSPContext createContext(
      String? tdomain, Smb2NegotiateResponse negoResp, bool doSigning) {
    String? host = getTargetHost();
    return credentials.createContext(
        config, tdomain, host, negoResp.securityBuffer!, doSigning);
  }

  static Uint8List? createToken(SSPContext ctx, Uint8List token) {
    return ctx.initSecContext(token, 0, token.length);
  }
}
