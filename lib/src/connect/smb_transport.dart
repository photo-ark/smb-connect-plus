// Modified for smb_connect_plus by PhotoArk contributors; see CHANGES.md.
// SPDX-FileCopyrightText: 2025-2026 Open Mobile Platform LLC <community@omp.ru>
// SPDX-License-Identifier: Apache-2.0

import 'dart:async';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:mutex/mutex.dart';
import 'package:pointycastle/export.dart';
import 'package:smb_connect_plus/src/buffer_cache.dart';
import 'package:smb_connect_plus/src/configuration.dart';
import 'package:smb_connect_plus/src/connect/common/common_server_message_block.dart';
import 'package:smb_connect_plus/src/connect/common/common_server_message_block_request.dart';
import 'package:smb_connect_plus/src/connect/common/common_server_message_block_response.dart';
import 'package:smb_connect_plus/src/connect/common/request.dart' as request2;
import 'package:smb_connect_plus/src/connect/common/smb_negotiation.dart';
import 'package:smb_connect_plus/src/connect/common/smb_negotiation_response.dart';
import 'package:smb_connect_plus/src/connect/impl/smb1/com/smb_com_blank_response.dart';
import 'package:smb_connect_plus/src/connect/impl/smb1/com/smb_com_negotiate.dart';
import 'package:smb_connect_plus/src/connect/impl/smb1/com/smb_com_negotiate_response.dart';
import 'package:smb_connect_plus/src/connect/impl/smb1/com/smb_com_read_and_x_response.dart';
import 'package:smb_connect_plus/src/connect/impl/smb1/smb_com_constants.dart';
import 'package:smb_connect_plus/src/connect/impl/smb1/trans/smb_com_transaction.dart';
import 'package:smb_connect_plus/src/connect/impl/smb1/trans/smb_com_transaction_response.dart';
import 'package:smb_connect_plus/src/connect/impl/smb2/nego/encryption_negotiate_context.dart';
import 'package:smb_connect_plus/src/connect/impl/smb2/nego/smb2_negotiate_request.dart';
import 'package:smb_connect_plus/src/connect/impl/smb2/nego/smb2_negotiate_response.dart';
import 'package:smb_connect_plus/src/connect/impl/smb2/server_message_block2_request.dart';
import 'package:smb_connect_plus/src/connect/impl/smb2/server_message_block2_response.dart';
import 'package:smb_connect_plus/src/connect/impl/smb2/smb2_constants.dart';
import 'package:smb_connect_plus/src/connect/transport/request.dart';
import 'package:smb_connect_plus/src/connect/transport/response.dart';
import 'package:smb_connect_plus/src/crypto/crypto.dart';
import 'package:smb_connect_plus/src/dialect_version.dart';
import 'package:smb_connect_plus/src/exceptions.dart';
import 'package:smb_connect_plus/src/fixes/atomic_integer.dart';
import 'package:smb_connect_plus/src/smb/nt_status.dart';
import 'package:smb_connect_plus/src/smb/request_param.dart';
import 'package:smb_connect_plus/src/smb_constants.dart';
import 'package:smb_connect_plus/src/utils/base.dart';
import 'package:smb_connect_plus/src/utils/bytes.dart';
import 'package:smb_connect_plus/src/utils/encdec.dart';
import 'package:smb_connect_plus/src/utils/extensions.dart';
import 'package:smb_connect_plus/src/utils/socket/socket_reader.dart';
import 'package:smb_connect_plus/src/utils/socket/socket_writer.dart';

class _CreditWindow {
  _CreditWindow({int initial = 1}) : _available = initial;

  static const capacity = 512;
  int _available;
  final List<({int permits, Completer<void> completer})> _waiters = [];

  int get availablePermits => _available;

  Future<void> acquire(int permits) {
    if (permits <= 0) return Future.value();
    if (_waiters.isEmpty && _available >= permits) {
      _available -= permits;
      return Future.value();
    }
    final completer = Completer<void>();
    _waiters.add((permits: permits, completer: completer));
    _drain();
    return completer.future;
  }

  void release(int permits) {
    if (permits <= 0) return;
    _available = min(capacity, _available + permits);
    _drain();
  }

  void _drain() {
    while (_waiters.isNotEmpty) {
      final waiter = _waiters.first;
      if (_available < waiter.permits) return;
      _waiters.removeAt(0);
      _available -= waiter.permits;
      waiter.completer.complete();
    }
  }
}

class PeekKeyResult {
  final int messageId;
  final Uint8List? decryptedData;

  PeekKeyResult(
    this.messageId,
    this.decryptedData,
  );
}

typedef CompleteResponse = ({
  CommonServerMessageBlockResponse response,
  Completer<CommonServerMessageBlockResponse> completer
});

typedef OnSmbDisconnect = Function(SmbTransport transport);

class SmbTransport {
  bool _smb2 = false;
  bool _doPreauth = false;
  final Configuration config;
  OnSmbDisconnect? onDisconnect;
  // final Address _address;
  final String host;
  int _port;
  bool _isPeeking = false;
  // SocketReader2 invokes the callback for every socket event. Keep response
  // framing and body reads serialized; otherwise a second callback can enter
  // while the first one is still consuming a packet body and interpret body
  // bytes as a new SMB header.
  bool _readerProcessing = false;

  final Uint8List _sbuf = Uint8List(1024);
  final _mid = AtomicInteger(0);

  late Socket _socket;
  late SocketReader2 _inp;
  late SocketWriter _out;

  late final bool _signingEnforced;
  // ignore: prefer_final_fields
  int _desiredCredits = 512;
  final _CreditWindow _credits = _CreditWindow();
  SmbNegotiationResponse? _negotiated;
  MessageDigest _preauthDigest = Crypto.getSHA512();
  Uint8List _preauthIntegrityHash =
      Uint8List(Smb2Constants.PREAUTH_HASH_VALUE_LENGTH);

  EncryptionAlgorithm _encryptionAlgorithm = EncryptionAlgorithm.CCM;

  final Map<int, CompleteResponse> responses = {};
  final Map<int, int> _inFlightCreditCharges = {};

  Uint8List? encryptionKey;
  Uint8List? decryptionKey;
  Uint8List? signingKey;
  int numberOfAttempts;
  int sessionId = 0;

  SmbTransport(
    this.config,
    this.host, [
    this._port = 0,
    this._signingEnforced = false,
    this.numberOfAttempts = 5,
  ]);

  Future close() async {
    if (config.debugPrint) {
      print("Smb transport close called");
    }
    await _inp.close();
    // await _out.close();
    await _socket.close();
  }

  Future<bool> checkAndReconnect() async {
    // Socket is a late non-null field. The reader invokes this hook after a
    // disconnect; a reconnect is currently handled by the owning connection.
    // Keep the method as a cheap capability probe for streaming callers.
    return true;
  }

  SmbNegotiationResponse? getNegotiatedResponse() => _negotiated;

  Future<bool> ensureConnected() async {
    if (_negotiated != null) {
      return true;
    }
    return await _connect();
  }

  /// Negotiate Protocol Request / Response
  Future<bool> _connect() async {
    try {
      SmbNegotiation resp = await _negotiate();

      // if (resp.response == null) {
      //   throw SmbException("Failed to connect.");
      // }

      if (!resp.response.isValid(resp.request)) {
        throw SmbException("This client is not compatible with the server.");
      }

      // bool serverRequireSig = resp.response.isSigningRequired();
      // bool serverEnableSig = resp.response.isSigningEnabled();
      // if ( log.isDebugEnabled() ) {
      //     log.debug(
      //         "Signature negotiation enforced $_signingEnforced (server $serverRequireSig) enabled "
      //                 + this.getContext().getConfig().isSigningEnabled() + " (server $serverEnableSig)");
      // }
      final SmbNegotiationResponse response = resp.response;
      if (response is Smb2NegotiateResponse) {
        _processSelectedCipher(response.selectedCipher);
      }

      _negotiated = response;

      if (response.getSelectedDialect()?.atLeast(DialectVersion.SMB311) ==
          true) {
        _updateDigest(response);
        Uint8List hashBuf;

        var buf = resp.requestBuffer;
        if (buf != null) {
          hashBuf = buf;
        } else {
          throw SmbException("Request buffer for preauth is null");
        }

        _preauthIntegrityHash.fill();
        updatePreauthHash(hashBuf, hashBuf.length);

        buf = resp.responseBuffer;
        if (buf != null) {
          hashBuf = buf;
        } else {
          throw SmbException("Response buffer for preauth is null");
        }
        updatePreauthHash(hashBuf, hashBuf.length);
      }
      return true;
    } catch (e) {
      print(e);
      return false;
    }
  }

  void _updateDigest(SmbNegotiationResponse negotiatedResponse) {
    if (!_smb2) {
      throw SmbUnsupportedOperationException();
    }

    Smb2NegotiateResponse resp = negotiatedResponse as Smb2NegotiateResponse;
    switch (resp.selectedPreauthHash) {
      case 1:
        _preauthDigest = Crypto.getSHA512();
        break;
      default:
        throw SmbUnsupportedOperationException();
    }
  }

  void updatePreauthHash(Uint8List buffer, int size) {
    _preauthIntegrityHash =
        _calculatePreauthHash(_preauthIntegrityHash, buffer, size);
  }

  Uint8List _calculatePreauthHash(
      Uint8List oldHash, Uint8List input, int inputSize) {
    _preauthDigest.reset();
    _preauthDigest.update(oldHash, 0, oldHash.length);
    _preauthDigest.update(input, 0, inputSize);
    return _preauthDigest.digest();
  }

  void _processSelectedCipher(int selectedCipher) {
    switch (selectedCipher) {
      case EncryptionNegotiateContext.CIPHER_AES128_GCM:
        if (config.debugPrint) {
          print("Using GCM");
        }
        _encryptionAlgorithm = EncryptionAlgorithm.GCM;
        break;
      case EncryptionNegotiateContext.CIPHER_AES128_CCM:
      default:
        if (config.debugPrint) {
          print("Using default CCM");
        }
        _encryptionAlgorithm = EncryptionAlgorithm.CCM;
        break;
    }
  }

  Future<bool> disconnect(bool hard, [bool inUse = true]) async {
    if (config.debugPrint) {
      print("SmbTransport was disconnect call");
    }
    await _socket.close();
    return true;
  }

  void onListenReader() {
    if (_readerProcessing) return;
    _readerProcessing = true;
    _drainResponses().whenComplete(() {
      _readerProcessing = false;
      // A callback may have arrived while the current packet was being
      // decoded. Drain any complete packet that is already buffered.
      if (responses.isNotEmpty && _inp.available() > 0) {
        onListenReader();
      }
    });
  }

  Future<void> _drainResponses() async {
    if (responses.isEmpty) return;
    var key = await _peekKey();
    while (key != null) {
      final int messageId = key.messageId;
      var completer = responses.remove(messageId);
      final charge = _inFlightCreditCharges[messageId];
      if (completer != null) {
        try {
          await _doRecv(completer.response, key.decryptedData);
          completer.response.setReceived();
          if (completer.response.isReceived()) {
            _inFlightCreditCharges.remove(messageId);
            if (completer.response is ServerMessageBlock2Response) {
              final granted = max(
                  1,
                  (completer.response as ServerMessageBlock2Response)
                      .getGrantedCredits());
              _credits.release(granted);
            } else if (charge != null) {
              _credits.release(charge);
            }
            completer.completer.complete(completer.response);
          } else {
            responses[messageId] = completer;
          }
        } catch (error, stackTrace) {
          if (charge != null) _credits.release(charge);
          if (!completer.completer.isCompleted) {
            completer.completer.completeError(error, stackTrace);
          }
        }
      }

      if (key.decryptedData != null) {
        getBufferCache().releaseBuffer(key.decryptedData!);
      }
      key = null;
      if (responses.isNotEmpty && _inp.available() > 0) {
        key = await _peekKey();
      }
    }
  }

  Future<SmbNegotiation> _negotiate() async {
    // We cannot use Transport.sendrecv() yet because
    // the Transport thread is not setup until doConnect()
    // returns and we want to suppress all communication
    // until we have properly negotiated.
    //
    if (_port == 139) {
      await _ssn139();
    } else {
      if (_port == 0) {
        _port = SmbConstants.DEFAULT_PORT; // 445
      }
      var socket = await Socket.connect(host, SmbConstants.DEFAULT_PORT,
          timeout: Duration(milliseconds: config.soTimeout));
      _socket = socket;
      // ignore: unawaited_futures
      socket.done.then((e) {
        if (config.debugPrint) {
          print("Smb socket diconnected from done");
        }
        onDisconnect?.call(this);
      });

      _inp = SocketReader2(socket, onListenReader,
          debugPrint: config.debugPrintLowLevel);
      _out = SocketWriter(socket, debugPrint: config.debugPrintLowLevel);
    }

    SmbComNegotiate comNeg = SmbComNegotiate(config, _signingEnforced);
    await _negotiateWrite(comNeg, true);
    await _negotiatePeek();

    SmbNegotiationResponse? resp;

    if (!isSMB2()) {
      if (config.minimumVersion.isSMB2) {
        throw SmbConnectException("Server does not support SMB2");
      }
      resp = SmbComNegotiateResponse(config);
      resp.decode(_sbuf, 4);
      resp.setReceived();
      _sbuf.fill();
    } else {
      Smb2NegotiateResponse r = Smb2NegotiateResponse(config);
      r.decode(_sbuf, 4);
      r.setReceived();
      _sbuf.fill();

      if (r.dialectRevision == Smb2Constants.SMB2_DIALECT_ANY) {
        return await _negotiate2(r);
      } else if (r.dialectRevision != Smb2Constants.SMB2_DIALECT_0202) {
        throw SmbConnectException(
            "Server returned invalid dialect verison in multi protocol negotiation");
      }
      // FIXME: permits & credits
      int permits = r.getInitialCredits();
      if (permits > 0) {
        _credits.release(permits);
      }
      return SmbNegotiation(
          Smb2NegotiateRequest(
              config,
              _signingEnforced
                  ? Smb2Constants.SMB2_NEGOTIATE_SIGNING_REQUIRED
                  : Smb2Constants.SMB2_NEGOTIATE_SIGNING_ENABLED),
          r,
          null,
          null);
    }

    /// FIXME: permits & credits
    int permits = resp.getInitialCredits();
    if (permits > 0) {
      _credits.release(permits);
    }
    _sbuf.fill();
    return SmbNegotiation(comNeg, resp, null, null);
  }

  Future<void> _ssn139() async {
    // Name calledName = Name(config, _address.firstCalledName(), 0x20, null);
    // do {
    //   _socket = await Socket.connect(_host, 139);
    //   // if ( this.localAddr != null )
    //   //     this.socket.bind(new InetSocketAddress(this.localAddr, this.localPort));
    //   // this.socket.setSoTimeout(this.transportContext.getConfig().soTimeout);

    //   _inp = SocketReader2(_socket);
    //   _out = SocketWriter(_socket);

    //   SessionServicePacket ssp = SessionRequestPacket.name(
    //       config, calledName, tc.getNameServiceClient().getLocalName());
    //   _out.write(_wbuf, 0, ssp.writeWireFormat(_wbuf, 0));
    //   if (await readn(_inp, _wbuf, 0, 4) < 4) {
    //     // try {
    //     _socket.close();
    //     // } catch (ioe) {
    //     //IOException
    //     // log.debug("Failed to close socket", ioe);
    //     // }
    //     throw SmbException("EOF during NetBIOS session request");
    //   }
    //   switch (_rbuf[0] & 0xFF) {
    //     case SessionServicePacket.POSITIVE_SESSION_RESPONSE:
    //       // if ( log.isDebugEnabled() ) {
    //       //     log.debug("session established ok with " + _address);
    //       // }
    //       return;
    //     case SessionServicePacket.NEGATIVE_SESSION_RESPONSE:
    //       int errorCode = await _inp.readByte() & 0xFF;
    //       switch (errorCode) {
    //         case NbtException.CALLED_NOT_PRESENT:
    //         case NbtException.NOT_LISTENING_CALLED:
    //           _socket.close();
    //           break;
    //         default:
    //           disconnect(true);
    //           throw NbtException(NbtException.ERR_SSN_SRVC, errorCode);
    //       }
    //       break;
    //     case -1:
    //       disconnect(true);
    //       throw NbtException(
    //           NbtException.ERR_SSN_SRVC, NbtException.CONNECTION_REFUSED);
    //     default:
    //       disconnect(true);
    //       throw NbtException(NbtException.ERR_SSN_SRVC, 0);
    //   }
    // } while ((calledName.name = _address.nextCalledName(tc)) != null);

    throw SmbIOException(
        "Failed to establish session with $host on port $_port");
  }

  Future<int> _negotiateWrite(
      CommonServerMessageBlockRequest req, bool setmid) async {
    if (setmid) {
      makeKey(req);
    } else {
      req.setMid(0);
      _mid.set(1);
    }
    int n = req.encode(_sbuf, 4);
    // NetBIOS session headers use a 24-bit big-endian length. Keeping only
    // 16 bits made payloads of exactly 64 KiB wrap to zero and caused larger
    // SMB2 writes to be rejected or desynchronise the stream.
    Encdec.encUint32BE(n & 0xFFFFFF, _sbuf, 0);

    /// 4 int ssn msg header */
    _out.write(_sbuf, 0, 4 + n);
    await _out.flush();
    _sbuf.fill();
    return n;
  }

  Future<void> _negotiatePeek() async {
    /// Note the Transport thread isn't running yet so we can
    /// read from the socket here.
    if (await _peekKey() == null) {
      /// try to read header */
      throw "transport closed in negotiate"; //IOException("transport closed in negotiate")
    }
    int size = Encdec.decUint16BE(_sbuf, 2) & 0xFFFF;
    if (size < 33 || (4 + size) > _sbuf.length) {
      throw "Invalid payload size: $size"; //IOException("Invalid payload size: $size")
    }
    int hdrSize = isSMB2()
        ? Smb2Constants.SMB2_HEADER_LENGTH
        : SmbConstants.SMB1_HEADER_LENGTH;
    await readn(_inp, _sbuf, 4 + hdrSize, size - hdrSize);
  }

  Future<SmbNegotiation> _negotiate2(Smb2NegotiateResponse? first) async {
    int securityMode = _getRequestSecurityMode(first);

    // further negotiation needed
    Smb2NegotiateRequest smb2neg = Smb2NegotiateRequest(config, securityMode);
    Smb2NegotiateResponse? r;
    Uint8List? negoReqBuffer;
    Uint8List? negoRespBuffer;
    try {
      smb2neg.setRequestCredits(
          max(1, _desiredCredits - _credits.availablePermits));

      int reqLen = await _negotiateWrite(smb2neg, first != null);

      await _negotiatePeek();

      r = smb2neg.initResponse(config);
      int respLen = r.decode(_sbuf, 4);
      r.setReceived();

      _doPreauth = r.dialectRevision == Smb2Constants.SMB2_DIALECT_0311;
      if (_doPreauth) {
        negoReqBuffer = Uint8List(reqLen);
        smb2neg.encode(negoReqBuffer, 0);
        negoRespBuffer = Uint8List(respLen);
        byteArrayCopy(
            src: _sbuf,
            srcOffset: Smb2Constants.NET_BIOS_HEADER_LENGTH,
            dst: negoRespBuffer,
            dstOffset: 0,
            length: respLen);
      }
      _sbuf.fill();
      return SmbNegotiation(smb2neg, r, negoReqBuffer, negoRespBuffer);
    } finally {
      int grantedCredits = r?.getGrantedCredits() ?? 0;
      if (grantedCredits == 0) {
        grantedCredits = 1;
      }
      _credits.release(grantedCredits);
      _sbuf.fill();
    }
  }

  int makeKey(Request request, {int creditCharge = 1}) {
    int m = _mid.incrementAndGet() - 1;
    if (!isSMB2()) {
      m = (m % 32000);
    } else if (creditCharge > 1) {
      for (var i = 1; i < creditCharge; i++) {
        _mid.incrementAndGet();
      }
    }
    (request as CommonServerMessageBlock).setMid(m);
    return m;
  }

  Future<PeekKeyResult?> _peekKey() async {
    if (_isPeeking) {
      if (config.debugPrint) {
        print('Already peeking, skipping');
      }
      return null;
    }
    _isPeeking = true;

    try {
      do {
        var n =
            await readn(_inp, _sbuf, 0, Smb2Constants.NET_BIOS_HEADER_LENGTH);
        if (n < Smb2Constants.NET_BIOS_HEADER_LENGTH) {
          return null;
        }
      } while (_sbuf[0] == 0x85);

      /// Dodge NetBIOS keep-alive */
      /// read smb header */
      if ((await readn(_inp, _sbuf, Smb2Constants.NET_BIOS_HEADER_LENGTH, 4)) <
          4) {
        return null;
      }

      while (true) {
        // SMB2 Transform Header (0xFD 'SMB')
        if (_sbuf[0] == 0x00 &&
            _sbuf[4] == 0xFD &&
            _sbuf[5] == Bytes.S_Byte &&
            _sbuf[6] == Bytes.M_Byte &&
            _sbuf[7] == Bytes.B_Byte) {
          _smb2 = true;

          int transformHeaderSize = Smb2Constants.SMB2_TRANSFORM_HEADER_LENGTH;
          int lenDiff = transformHeaderSize - 4;
          if (await readn(_inp, _sbuf, 8, lenDiff) < lenDiff) {
            return null;
          }

          Uint8List transformHeader = _sbuf.sublist(
              Smb2Constants.NET_BIOS_HEADER_LENGTH,
              Smb2Constants.SMB2_TRANSFORM_HEADER_LENGTH +
                  Smb2Constants.NET_BIOS_HEADER_LENGTH);

          int originalMessageSize = Encdec.decUint32LE(transformHeader, 36);
          if (config.debugPrint) {
            print('Encrypted message size: $originalMessageSize');
          }
          if (encryptionKey == null || encryptionKey!.length != 16) {
            print("No valid encryption key available for SMB3 decryption");
            return null;
          }

          Uint8List encryptedData = getBufferCache().getBuffer();
          if (await readn(_inp, encryptedData, 0, originalMessageSize) <
              originalMessageSize) {
            getBufferCache().releaseBuffer(encryptedData);
            return null;
          }

          Uint8List decryptedData;

          try {
            decryptedData = decryptPackage(
              transformHeader,
              encryptedData,
              decryptionKey!,
            );
          } catch (e) {
            if (config.debugPrint) {
              print("Failed to decrypt packet: ${e.toString()}");
            }
            getBufferCache().releaseBuffer(encryptedData);
            return null;
          } finally {
            getBufferCache().releaseBuffer(encryptedData);
          }

          final midHex = decryptedData.sublist(24, 32);
          final mid = Encdec.decUint64LE(midHex, 0);

          // NetBIOS Header
          _sbuf[0] = 0x00;
          Encdec.encUint16BE(originalMessageSize, _sbuf, 2);

          byteArrayCopy(
              src: decryptedData,
              srcOffset: 0,
              dst: _sbuf,
              dstOffset: Smb2Constants.NET_BIOS_HEADER_LENGTH,
              length: Smb2Constants.SMB2_HEADER_LENGTH);

          return PeekKeyResult(mid, decryptedData);
        }
        // SMB2 (0xFE 'SMB')
        else if (_sbuf[0] == 0x00 &&
            _sbuf[4] == 0xFE &&
            _sbuf[5] == Bytes.S_Byte &&
            _sbuf[6] == Bytes.M_Byte &&
            _sbuf[7] == Bytes.B_Byte) {
          _smb2 = true;

          int lenDiff = Smb2Constants.SMB2_HEADER_LENGTH -
              Smb2Constants.NET_BIOS_HEADER_LENGTH;
          if (await readn(_inp, _sbuf, 8, lenDiff) < lenDiff) {
            return null;
          }

          return PeekKeyResult(Encdec.decUint64LE(_sbuf, 28), null);
        }
        // SMB1 (0xFF 'SMB')
        else if (_sbuf[0] == 0x00 &&
            _sbuf[1] == 0x00 &&
            _sbuf[4] == 0xFF &&
            _sbuf[5] == Bytes.S_Byte &&
            _sbuf[6] == Bytes.M_Byte &&
            _sbuf[7] == Bytes.B_Byte) {
          int lenDiff = SmbConstants.SMB1_HEADER_LENGTH - 4;
          if (await readn(_inp, _sbuf, 8, lenDiff) < lenDiff) {
            return null;
          }

          return PeekKeyResult(Encdec.decUint16LE(_sbuf, 34) & 0xFFFF, null);
        }

        for (int i = 0; i < 7; i++) {
          _sbuf[i] = _sbuf[i + 1];
        }
        int b;
        if ((b = await _inp.readByte()) == -1) {
          return null;
        }
        _sbuf[7] = b;
      }
    } catch (e) {
      if (config.debugPrint) {
        print('Error in peekKey ${e.toString()}');
      }
      return null;
    } finally {
      _isPeeking = false;
    }
  }

  Uint8List decryptPackage(
    Uint8List transformHeader,
    Uint8List encryptedData,
    Uint8List decryptionKey,
  ) {
    if (transformHeader.length < Smb2Constants.SMB2_TRANSFORM_HEADER_LENGTH) {
      throw SmbException(
          "Invalid Transform Header size: expected ${Smb2Constants.SMB2_TRANSFORM_HEADER_LENGTH} bytes, got ${transformHeader.length} bytes");
    }

    ///
    /// Unless key returned is null or invalid Transport.loop() always
    /// calls doRecv() after and no one else but the transport thread
    /// should call doRecv(). Therefore it is ok to expect that the data
    /// in sbuf will be preserved for copying into BUF in doRecv().
    // 0x424D53FD
    int protocolId = Encdec.decUint32LE(transformHeader, 0);

    Uint8List signature = transformHeader.sublist(4, 20);

    Uint8List nonce = transformHeader.sublist(20, 36);

    int originalMessageSize = Encdec.decUint32LE(transformHeader, 36);

    Uint8List associatedData =
        transformHeader.sublist(20, Smb2Constants.SMB2_TRANSFORM_HEADER_LENGTH);

    if (protocolId != Smb2Constants.SMB2_TRANSFORM_HEADER_PROTOCOL_ID) {
      throw SmbException(
          "Invalid ProtocolId in Transform Header: 0x${protocolId.toRadixString(16)}");
    }

    final int realNonceLength = _encryptionAlgorithm.nonceLength;
    Uint8List realNonce = nonce.sublist(0, realNonceLength);
    for (int i = realNonceLength; i < 16; i++) {
      if (nonce[i] != 0) {
        if (config.debugPrint) {
          print("Warning: Nonce has non-zero reserved bytes at position $i");
        }
        nonce[i] = 0;
      }
    }

    final params = AEADParameters(
      KeyParameter(decryptionKey),
      128,
      realNonce,
      associatedData,
    );

    final AEADBlockCipher cipher;

    switch (_encryptionAlgorithm) {
      case EncryptionAlgorithm.CCM:
        cipher = CCMBlockCipher(AESEngine())..init(false, params);
      case EncryptionAlgorithm.GCM:
        cipher = GCMBlockCipher(AESEngine())..init(false, params);
    }

    Uint8List toDecrypt = Uint8List.fromList(
        encryptedData.sublist(0, originalMessageSize) + signature);
    Uint8List decrypted = cipher.process(toDecrypt);
    int decryptedLength = decrypted.length;

    if (config.debugPrint) {
      print(
          "Decrypted data (first 32 bytes): ${decrypted.sublist(3, min(36, decryptedLength)).toHexString()}");
      print(
          "Decrypted data length: $decryptedLength (expected: $originalMessageSize)");
    }

    if (decryptedLength != originalMessageSize) {
      throw SmbException(
          "Decrypted data size ($decryptedLength) doesn't match OriginalMessageSize ($originalMessageSize)");
    }

    return decrypted;
  }

  int _getRequestSecurityMode(Smb2NegotiateResponse? first) {
    int securityMode = Smb2Constants.SMB2_NEGOTIATE_SIGNING_ENABLED;
    if (_signingEnforced || (first != null && first.isSigningRequired())) {
      securityMode = Smb2Constants.SMB2_NEGOTIATE_SIGNING_REQUIRED |
          Smb2Constants.SMB2_NEGOTIATE_SIGNING_ENABLED;
    }

    return securityMode;
  }

  Uint8List getPreauthIntegrityHash() => _preauthIntegrityHash;

  BufferCache getBufferCache() {
    return BufferCacheImpl(config.maximumBufferSize); // getBufferCacheSize());
  }

  Future<T?> send<T extends CommonServerMessageBlockResponse>(
      CommonServerMessageBlockRequest request, T? response) async {
    try {
      var resp = response ?? request.getResponse() as T;
      await doSend(request);
      // await _doRecv(resp);
      return resp;
    } catch (e) {
      return null;
    }
  }

  final Mutex sendrecvMutex = Mutex();
  // Serializes socket writes while allowing SMB2 responses to complete out of order.
  final Mutex pipelinedSendMutex = Mutex();

  Future<SmbComTransactionResponse> sendrecvComTransaction(
      SmbComTransaction request, SmbComTransactionResponse response,
      [Set<RequestParam>? params]) async {
    response.setCommand(request.getCommand());
    SmbComTransaction req = request; // as SmbComTransaction;
    SmbComTransactionResponse resp = response; // as SmbComTransactionResponse;
    resp.reset();
    _negotiated?.setupRequest(request);

    ///
    /// First request w/ interim response
    ///
    try {
      req.setBuffer(config.bufferCache.getBuffer());
      req.nextElement();
      if (req.hasMoreElements()) {
        SmbComBlankResponse interim = SmbComBlankResponse(config);
        await sendrecv(req, response: interim, params: params);
        if (interim.getErrorCode() != 0) {
          // checkStatus(req, interim);
        }
        req.nextElement().getMid();
      } else {
        makeKey(req);
      }

      try {
        resp.clearReceived();
        int timeout = getResponseTimeout(req);
        if (params?.contains(RequestParam.NO_TIMEOUT) != true) {
          resp.setExpiration(currentTimeMillis() + timeout);
        } else {
          resp.setExpiration(null);
        }

        final txbuf = config.bufferCache.getBuffer();
        resp.setBuffer(txbuf);

        ///
        /// Send multiple fragments
        ///
        bool hasMore;
        do {
          // doSend0(req)
          await doSend(req, params);
          hasMore = req.hasMoreElements();
          if (hasMore) {
            req.nextElement();
          }
        } while (hasMore);

        ///
        /// Receive multiple fragments
        ///
        await waitResponse(req.getMid(), response);

        if (resp.getErrorCode() != 0) {
          // checkStatus(req, resp);
        }
        return response;
      } finally {
        var buff = resp.releaseBuffer();
        if (buff != null) {
          config.bufferCache.releaseBuffer(buff);
        }
      }
    } catch (ie) {
      // throw new TransportException(ie);
    } finally {
      var buff = req.releaseBuffer();
      if (buff != null) {
        config.bufferCache.releaseBuffer(buff);
      }
    }
    return response;
  }

  Future<T> sendrecv<T extends CommonServerMessageBlockResponse>(
    CommonServerMessageBlockRequest request, {
    CommonServerMessageBlockResponse? response,
    Set<RequestParam>? params,
  }) async {
    int attempts = (params?.contains(RequestParam.NO_RETRY) == true)
        ? 1
        : numberOfAttempts;
    await sendrecvMutex.acquire();
    CommonServerMessageBlockResponse? resp;
    try {
      if (response == null) {
        if (request is request2.Request) {
          response = request.initResponse(config);
        } else {
          response = request.getResponse()!;
        }
      } else {
        response.setCommand(request.getCommand());
      }
      response.reset();
      _negotiated?.setupRequest(request);

      for (var i = 0; i < attempts; i++) {
        await doSend(request, params);

        if (params?.contains(RequestParam.RETAIN_PAYLOAD) == true) {
          response.setRetainPayload();
        }

        try {
          final id = request.getMid();
          if (id == 30 && config.debugPrint) print(response);
          resp = await waitResponse(request.getMid(), response);
          if (config.debugPrint) {
            print("Recv $id $request");
            print("Resp $id ${resp as T}");
          }
          return resp as T;
        } on TimeoutException catch (_) {
          if (config.debugPrint) {
            print("SmbTransport sent TimeoutException $i");
          }
        }
      }
      if (resp == null) {
        throw SmbException("SmbTransport cant send request: $request");
      }
      if (resp.isError()) {
        throw SmbException("SmbTransport request error: $request");
      }
      return resp as T;
    } finally {
      sendrecvMutex.release();
    }
  }

  Uint8List generateTransformHeader(Uint8List signature, Uint8List nonce,
      int messageSize, int flags, Uint8List sessionId) {
    Uint8List buffer = Uint8List(Smb2Constants.SMB2_TRANSFORM_HEADER_LENGTH);

    // Write ProtocolId (4 bytes)
    Encdec.encUint32LE(
        Smb2Constants.SMB2_TRANSFORM_HEADER_PROTOCOL_ID, buffer, 0);

    // Write Signature (16 bytes)
    byteArrayCopy(
        src: signature, srcOffset: 0, dst: buffer, dstOffset: 4, length: 16);

    // Write Nonce (16 bytes)
    byteArrayCopy(
        src: nonce, srcOffset: 0, dst: buffer, dstOffset: 20, length: 16);

    // Write Message Size (4 bytes)
    Encdec.encUint32LE(messageSize, buffer, 36);

    // Write Reserved (2 bytes)
    Encdec.encUint32LE(0, buffer, 40);

    // Write Flags (2 bytes)
    Encdec.encUint32LE(flags, buffer, 42);

    // Write Session Id (8 bytes)
    byteArrayCopy(
        src: sessionId, srcOffset: 0, dst: buffer, dstOffset: 44, length: 8);

    return buffer;
  }

  Map<String, Uint8List> encryptData(Uint8List data, Uint8List nonce,
      Uint8List key, Uint8List associatedData) {
    if (config.debugPrint) {
      print("""
        Data to encrypt (first 32 bytes): ${data.sublist(0, min(32, data.length)).toHexString()}
        Associated Data: ${associatedData.toHexString()}
        Associated Data length: ${associatedData.length}
        Nonce: ${nonce.toHexString()}
        Key: ${key.toHexString()}
        """);
    }

    final params = AEADParameters(
      KeyParameter(key),
      128,
      nonce,
      associatedData,
    );

    final AEADBlockCipher cipher;

    switch (_encryptionAlgorithm) {
      case EncryptionAlgorithm.CCM:
        cipher = CCMBlockCipher(AESEngine())..init(true, params);
      case EncryptionAlgorithm.GCM:
        cipher = GCMBlockCipher(AESEngine())..init(true, params);
    }

    Uint8List output = cipher.process(data);
    int expectedEncrDataLength = data.length + 16;
    int actualLength = output.length;

    if (expectedEncrDataLength != actualLength) {
      throw SmbException(
          "Wrong encrypted data size! Expected: $expectedEncrDataLength, actual: $actualLength");
    }

    Uint8List encryptedData = output.sublist(0, data.length);
    Uint8List signature = output.sublist(data.length, actualLength);

    return {
      'encryptedData': encryptedData,
      'signature': signature,
    };
  }

  Uint8List generateNonce() {
    Uint8List nonce = Uint8List(16);
    int nonceLength = _encryptionAlgorithm.nonceLength;

    for (int i = 0; i < nonceLength; i++) {
      nonce[i] = Random().nextInt(256);
    }
    for (int i = nonceLength; i < 16; i++) {
      nonce[i] = 0;
    }
    return nonce;
  }

  @protected
  Future<void> doSend(CommonServerMessageBlockRequest request,
      [Set<RequestParam>? params]) async {
    CommonServerMessageBlockRequest? chain = request;
    while (chain != null) {
      if (chain.getMid() == 0) {
        final charge = chain is ServerMessageBlock2Request
            ? max(1, chain.getCreditCharge())
            : 1;
        makeKey(chain, creditCharge: charge);
      }
      var nextChain = chain.getNext();
      chain = nextChain;
    }

    int reqCredits = 1;
    if (request.getCreditCost() == 0) {
      request.setRequestCredits(reqCredits);
    } else if (request is ServerMessageBlock2Request && request.credit == 0) {
      request.credit = 1;
    }
    if (config.debugPrint) {
      print("Send $request");
    }

    final command = request.getCommand();

    if (command != Smb2Constants.SMB2_SESSION_SETUP &&
        command != Smb2Constants.SMB2_NEGOTIATE &&
        config.isEncrypted &&
        encryptionKey != null &&
        encryptionKey!.length == 16) {
      Uint8List tempBuffer = getBufferCache().getBuffer();
      try {
        CommonServerMessageBlock smb = request as CommonServerMessageBlock;
        int n = smb.encode(tempBuffer, 4);
        Uint8List payload = tempBuffer.sublist(4, 4 + n);
        int originalMessageSize = payload.length;

        Uint8List nonce = generateNonce();

        Uint8List transformHeader =
            Uint8List(Smb2Constants.SMB2_TRANSFORM_HEADER_LENGTH);
        writeTransformHeaderWireFormat(
            transformHeader, 0, nonce, originalMessageSize, sessionId);

        Uint8List associatedData = transformHeader.sublist(
            20, Smb2Constants.SMB2_TRANSFORM_HEADER_LENGTH);

        Map<String, Uint8List> encryptionResult = encryptData(
            payload,
            nonce.sublist(0, _encryptionAlgorithm.nonceLength),
            encryptionKey!,
            associatedData);
        Uint8List encryptedData = encryptionResult['encryptedData']!;
        Uint8List signature = encryptionResult['signature']!;

        for (int i = 0; i < 16; i++) {
          transformHeader[4 + i] = signature[i];
        }
        int totalSize = transformHeader.length + encryptedData.length;
        Uint8List buffer = Uint8List(4 + totalSize);

        // NetBIOS Session Service Header
        buffer[0] = 0x00;
        buffer[1] = ((totalSize >> 16) & 0xFF).toInt();
        buffer[2] = ((totalSize >> 8) & 0xFF).toInt();
        buffer[3] = (totalSize & 0xFF).toInt();

        // Transform Header
        for (int i = 0; i < transformHeader.length; i++) {
          buffer[4 + i] = transformHeader[i];
        }

        // Encrypted data
        for (int i = 0; i < encryptedData.length; i++) {
          buffer[4 + transformHeader.length + i] = encryptedData[i];
        }

        // Sending data
        _out.write(buffer, 0, buffer.length);
        await _out.flush();
        return;
      } catch (e) {
        await _sendUnencrypted(request);
      } finally {
        getBufferCache().releaseBuffer(tempBuffer);
      }
    } else {
      try {
        await _sendUnencrypted(request);
      } catch (e) {
        rethrow;
      }
    }
    return;
  }

  Future<void> _sendUnencrypted(
    CommonServerMessageBlockRequest request,
  ) async {
    config.isEncrypted = false;
    // Sending without encryption
    CommonServerMessageBlock smb = request as CommonServerMessageBlock;
    Uint8List buffer = getBufferCache().getBuffer();
    try {
      int n = smb.encode(buffer, 4);
      // The first byte is the NetBIOS message type (0); the following three
      // bytes carry the full SMB payload length.
      Encdec.encUint32BE(n & 0xFFFFFF, buffer, 0);

      try {
        _out.write(buffer, 0, 4 + n);
        await _out.flush();
      } on StateError catch (e) {
        if (e.message.contains('closed') == true) {
          throw SmbException("Cannot send message: socket is closed");
        }
        rethrow;
      }
    } finally {
      getBufferCache().releaseBuffer(buffer);
    }
  }

  int writeTransformHeaderWireFormat(Uint8List dst, int dstIndex,
      Uint8List nonce, int originalMessageSize, int sessionId) {
    int start = dstIndex;

    // ProtocolId: 0x424D53FD ("BSMF" + 0xFD)
    Encdec.encUint32LE(
        Smb2Constants.SMB2_TRANSFORM_HEADER_PROTOCOL_ID, dst, dstIndex);
    dstIndex += 4;

    // Signature (16 bytes)
    dstIndex += 16;

    // Nonce (16 bytes)
    for (int i = 0; i < nonce.length; i++) {
      dst[dstIndex + i] = nonce[i];
    }
    dstIndex += 16;

    // OriginalMessageSize (4 bytes)
    Encdec.encUint32LE(originalMessageSize, dst, dstIndex);
    dstIndex += 4;

    // Reserved (2 bytes)
    Encdec.encUint16LE(0, dst, dstIndex);
    dstIndex += 2;

    // Flags/EncryptionAlgorithm (2 bytes)
    Encdec.encUint16LE(
        Smb2Constants.SMB2_FLAGS_TRANSFORM_ENCRYPTED, dst, dstIndex);
    dstIndex += 2;

    // SessionId (8 bytes)
    Encdec.encUint64LE(sessionId, dst, dstIndex);

    return dstIndex - start;
  }

  Duration waitResponseTimeout = Duration(seconds: 60);

  Future<CommonServerMessageBlockResponse> _registerResponse(
    int key,
    CommonServerMessageBlockResponse response,
  ) async {
    final completer = Completer<CommonServerMessageBlockResponse>();
    responses[key] = (response: response, completer: completer);
    try {
      final result = await completer.future.timeout(
        waitResponseTimeout,
        onTimeout: () {
          responses.remove(key);
          throw TimeoutException(
              "Response timeout for key $key after 60 seconds");
        },
      );

      if (response.getCommand() == Smb2Constants.SMB2_READ) {
        int status = response.getErrorCode();
        if (status != NtStatus.NT_STATUS_OK &&
            status != NtStatus.NT_STATUS_END_OF_FILE) {
          if (config.debugPrint) {
            print(
                "READ response with error status: 0x${status.toRadixString(16)}");
          }
        }
      }

      return result;
    } catch (e) {
      responses.remove(key);
      rethrow;
    }
  }

  Future<CommonServerMessageBlockResponse> waitResponse(
    int key,
    CommonServerMessageBlockResponse response,
  ) =>
      _registerResponse(key, response);

  /// Sends an SMB2 request without taking the legacy send/receive mutex.
  /// The response entry is registered before the packet is written, allowing
  /// multiple requests to be in flight while the single reader dispatches by
  /// MessageId. SMB1 callers transparently use the serialized path.
  Future<T> sendrecvPipelined<T extends CommonServerMessageBlockResponse>(
    CommonServerMessageBlockRequest request, {
    CommonServerMessageBlockResponse? response,
    Set<RequestParam>? params,
  }) async {
    if (!isSMB2()) {
      return sendrecv<T>(request, response: response, params: params);
    }
    final resp = response ??
        (request is request2.Request
            ? request.initResponse(config)
            : request.getResponse()!);
    resp.setCommand(request.getCommand());
    resp.reset();
    if (params?.contains(RequestParam.RETAIN_PAYLOAD) == true) {
      resp.setRetainPayload();
    }
    _negotiated?.setupRequest(request);
    final charge = request is ServerMessageBlock2Request
        ? max(1, request.getCreditCharge())
        : 1;
    await _credits.acquire(charge);
    var creditReserved = true;
    if (request.getMid() == 0) {
      // Use the same MessageId allocator as the serialized path. The
      // negotiate/session setup flow advances [_mid]; a separate counter can
      // reuse IDs that the server has already seen and trigger
      // STATUS_INVALID_PARAMETER or a disconnected session.
      makeKey(request, creditCharge: charge);
    }
    final mid = request.getMid();
    _inFlightCreditCharges[mid] = charge;
    final responseFuture = _registerResponse(mid, resp);
    try {
      await pipelinedSendMutex.acquire();
      try {
        await doSend(request, params);
      } finally {
        pipelinedSendMutex.release();
      }
      final result = await responseFuture as T;
      creditReserved = false; // response dispatch returned the server grant
      return result;
    } catch (error, stackTrace) {
      final pending = responses.remove(mid);
      _inFlightCreditCharges.remove(mid);
      if (creditReserved) _credits.release(charge);
      creditReserved = false;
      if (pending != null && !pending.completer.isCompleted) {
        pending.completer.completeError(error, stackTrace);
      }
      // The response future may still be waiting on its completer when the
      // socket write itself fails. Observe that failure to avoid an unhandled
      // asynchronous error while preserving the original send error.
      responseFuture.catchError((_) => resp);
      rethrow;
    }
  }

  @protected
  Future<void> _doRecv(Response response, Uint8List? decryptedData) async {
    CommonServerMessageBlock resp = response as CommonServerMessageBlock;
    _negotiated!.setupResponse(response);
    if (isSMB2()) {
      await _doRecvSMB2(resp, decryptedData);
    } else {
      await _doRecvSMB1(resp);
    }
  }

  Future<int> _readAndValidateHeader() async {
    int fullMsgSize =
        (Encdec.decUint16BE(_sbuf, 2) & 0xFFFF) | (_sbuf[1] & 0xFF) << 16;

    if (fullMsgSize < (Smb2Constants.SMB2_HEADER_LENGTH + 1)) {
      throw SmbIOException("Invalid payload size: $fullMsgSize");
    }

    if (_sbuf[0] != 0x00 ||
        _sbuf[4] != 0xFE ||
        _sbuf[5] != Bytes.S_Byte ||
        _sbuf[6] != Bytes.M_Byte ||
        _sbuf[7] != Bytes.B_Byte) {
      throw SmbIOException("Synchronization problem");
    }

    return fullMsgSize;
  }

  Future<void> _doRecvSMB2(
      CommonServerMessageBlock response, Uint8List? decryptedData) async {
    try {
      int fullMsgSize = await _readAndValidateHeader();

      int nextCommandMsgSize = Encdec.decUint32LE(_sbuf, 4 + 20);
      int msgSize = nextCommandMsgSize != 0 ? nextCommandMsgSize : fullMsgSize;
      int maximumBufferSize = config.maximumBufferSize;

      if (msgSize > maximumBufferSize) {
        throw SmbIOException(
            "Message size $msgSize exceeds maximum buffer size $maximumBufferSize");
      }

      ServerMessageBlock2Response? curCommandMsg =
          response as ServerMessageBlock2Response;
      Uint8List buffer = getBufferCache().getBuffer();

      try {
        int currentMsgSize =
            nextCommandMsgSize != 0 ? nextCommandMsgSize : fullMsgSize;
        int readSize = 0;

        if (decryptedData != null) {
          if (readSize + currentMsgSize <= decryptedData.length) {
            byteArrayCopy(
                src: decryptedData,
                srcOffset: readSize,
                dst: buffer,
                dstOffset: 0,
                length: currentMsgSize);
            readSize += currentMsgSize;
          } else {
            throw SmbIOException("Decrypted data too short");
          }
        } else {
          byteArrayCopy(
              src: _sbuf,
              srcOffset: Smb2Constants.NET_BIOS_HEADER_LENGTH,
              dst: buffer,
              dstOffset: 0,
              length: Smb2Constants.SMB2_HEADER_LENGTH);
          await readn(_inp, buffer, Smb2Constants.SMB2_HEADER_LENGTH,
              currentMsgSize - Smb2Constants.SMB2_HEADER_LENGTH);
        }

        curCommandMsg.setReadSize(currentMsgSize);
        int decodedMsgLen = curCommandMsg.decode(buffer, 0);

        if (decodedMsgLen > currentMsgSize) {
          throw SmbIOException(
              "Decoded size $decodedMsgLen is more than read size $currentMsgSize");
        } else if (nextCommandMsgSize != 0 &&
            decodedMsgLen > nextCommandMsgSize) {
          throw SmbIOException("Overlapping commands");
        }
        fullMsgSize -= currentMsgSize;

        while (fullMsgSize > 0 && nextCommandMsgSize != 0) {
          curCommandMsg =
              curCommandMsg?.getNextResponse() as ServerMessageBlock2Response?;
          if (curCommandMsg == null) {
            if (decryptedData == null) {
              await _inp.skip(fullMsgSize);
            }
            break;
          }

          if (decryptedData != null) {
            byteArrayCopy(
                src: decryptedData,
                srcOffset: readSize,
                dst: buffer,
                dstOffset: 0,
                length: Smb2Constants.SMB2_HEADER_LENGTH);
            readSize += Smb2Constants.SMB2_HEADER_LENGTH;
          } else {
            await readn(_inp, buffer, 0, Smb2Constants.SMB2_HEADER_LENGTH);
          }

          nextCommandMsgSize = Encdec.decUint32LE(buffer, 20);

          if ((nextCommandMsgSize != 0 &&
                  nextCommandMsgSize > maximumBufferSize) ||
              (nextCommandMsgSize == 0 && fullMsgSize > maximumBufferSize)) {
            throw SmbIOException(
                "Message size ${nextCommandMsgSize != 0 ? nextCommandMsgSize : fullMsgSize} exceeds maximum buffer size $maximumBufferSize");
          }

          currentMsgSize =
              nextCommandMsgSize != 0 ? nextCommandMsgSize : fullMsgSize;

          curCommandMsg.setReadSize(currentMsgSize);

          final int remainingPacketSize =
              currentMsgSize - Smb2Constants.SMB2_HEADER_LENGTH;
          if (decryptedData != null) {
            byteArrayCopy(
                src: decryptedData,
                srcOffset: readSize,
                dst: buffer,
                dstOffset: Smb2Constants.SMB2_HEADER_LENGTH,
                length: remainingPacketSize);
            readSize += remainingPacketSize;
          } else {
            await readn(_inp, buffer, Smb2Constants.SMB2_HEADER_LENGTH,
                remainingPacketSize);
          }

          decodedMsgLen = curCommandMsg.decode(buffer, 0, compound: true);
          if (decodedMsgLen > currentMsgSize) {
            throw SmbIOException(
                "Decoded size $decodedMsgLen is more than read size $currentMsgSize");
          } else if (nextCommandMsgSize != 0 &&
              decodedMsgLen > nextCommandMsgSize) {
            throw SmbIOException("Overlapping commands");
          }
          fullMsgSize -= currentMsgSize;
        }
      } finally {
        getBufferCache().releaseBuffer(buffer);
      }
    } catch (e) {
      if (config.debugPrint) {
        print("Error in _doRecvSMB2: $e");
      }
      if (response.getCommand() != Smb2Constants.SMB2_READ) {
        rethrow;
      }
    }
  }

  Future<void> _doRecvSMB1(CommonServerMessageBlock resp) async {
    Uint8List buffer = getBufferCache().getBuffer();
    try {
      byteArrayCopy(
        src: _sbuf,
        srcOffset: 0,
        dst: buffer,
        dstOffset: 0,
        length: 4 + SmbConstants.SMB1_HEADER_LENGTH,
      );
      int size = (Encdec.decUint16BE(buffer, 2) & 0xFFFF);
      if (size < (SmbConstants.SMB1_HEADER_LENGTH + 1) ||
          (4 + size) > min(0xFFFF, config.maximumBufferSize)) {
        throw SmbIOException("Invalid payload size: $size");
      }
      int errorCode = Encdec.decUint32LE(buffer, 9) & 0xFFFFFFFF;
      if (resp.getCommand() == SmbComConstants.SMB_COM_READ_ANDX &&
          (errorCode == 0 || errorCode == NtStatus.NT_STATUS_BUFFER_OVERFLOW)) {
        // overflow indicator normal for pipe
        SmbComReadAndXResponse r = resp as SmbComReadAndXResponse;
        int off = SmbConstants.SMB1_HEADER_LENGTH;

        /// WordCount thru dataOffset always 27 */
        await readn(_inp, buffer, 4 + off, 27);
        off += 27;
        resp.decode(buffer, 4);

        /// EMC can send pad w/o data */
        int pad = r.getDataOffset() - off;
        if (r.getByteCount() > 0 && pad > 0 && pad < 4) {
          await readn(_inp, buffer, 4 + off, pad);
        }

        if (r.getDataLength() > 0) {
          await readn(_inp, r.getData()!, r.getOffset(), r.getDataLength());

          /// read direct */
        }
      } else {
        await readn(_inp, buffer, 4 + SmbConstants.SMB1_HEADER_LENGTH,
            size - SmbConstants.SMB1_HEADER_LENGTH);
        resp.decode(buffer, 4);
      }
    } finally {
      getBufferCache().releaseBuffer(buffer);
    }
  }

  // bool _checkStatus(ServerMessageBlock req, ServerMessageBlock resp) {
  //   bool cont = false;
  //   if (resp.getErrorCode() == 0x30002) {
  //     // if using DOS error codes this indicates a DFS referral
  //     resp.setErrorCode(NtStatus.NT_STATUS_PATH_NOT_COVERED);
  //   } else {
  //     resp.setErrorCode(SmbException.getStatusByCode(resp.getErrorCode()));
  //   }
  //   switch (resp.getErrorCode()) {
  //     case NtStatus.NT_STATUS_OK:
  //       cont = true;
  //       break;
  //     case NtStatus.NT_STATUS_ACCESS_DENIED:
  //     case NtStatus.NT_STATUS_WRONG_PASSWORD:
  //     case NtStatus.NT_STATUS_LOGON_FAILURE:
  //     case NtStatus.NT_STATUS_ACCOUNT_RESTRICTION:
  //     case NtStatus.NT_STATUS_INVALID_LOGON_HOURS:
  //     case NtStatus.NT_STATUS_INVALID_WORKSTATION:
  //     case NtStatus.NT_STATUS_PASSWORD_EXPIRED:
  //     case NtStatus.NT_STATUS_ACCOUNT_DISABLED:
  //     case NtStatus.NT_STATUS_ACCOUNT_LOCKED_OUT:
  //     case NtStatus.NT_STATUS_TRUSTED_DOMAIN_FAILURE:
  //       throw SmbAuthException(
  //           SmbException.getMessageByCode(resp.getErrorCode()));
  //     case 0xC00000BB: // NT_STATUS_NOT_SUPPORTED
  //       throw SmbUnsupportedOperationException();
  //     case NtStatus.NT_STATUS_PATH_NOT_COVERED:
  //     // samba fails to report the proper status for some operations
  //     case 0xC00000A2: // NT_STATUS_MEDIA_WRITE_PROTECTED
  //       // FIXME: checkReferral(resp, req.getPath(), req);
  //       break;
  //     case NtStatus.NT_STATUS_BUFFER_OVERFLOW:
  //       break; /* normal for DCERPC named pipes */
  //     case NtStatus.NT_STATUS_MORE_PROCESSING_REQUIRED:
  //       break; /* normal for NTLMSSP */
  //     default:
  //       // if (log.isDebugEnabled()) {
  //       //   log.debug("Error code: 0x" +
  //       //       Hexdump.toHexString(resp.getErrorCode(), 8) +
  //       //       " for " +
  //       //       req.getClass().getSimpleName());
  //       // }
  //       throw SmbException.code(resp.getErrorCode(), null);
  //   }
  //   if (resp.isVerifyFailed()) {
  //     throw SmbException("Signature verification failed.");
  //   }
  //   return cont;
  // }

  @protected
  int getResponseTimeout(Request req) {
    if (req is CommonServerMessageBlockRequest) {
      int? overrideTimeout = req.getOverrideTimeout();
      if (overrideTimeout != null) {
        return overrideTimeout;
      }
    }
    return config.responseTimeout;
  }

  bool isSMB2() {
    if (config.forceSmb1) {
      return false;
    }
    return _smb2;
  }

  bool isSigningEnforced() => _signingEnforced;

  /// Read bytes from the input stream into a buffer
  Future<int> readn(SocketReader inp, Uint8List b, int off, int len) async {
    try {
      int i = 0, n = -5;
      int maxRetries = 3;
      int retryCount = 0;

      if (off + len > b.length) {
        throw SmbIOException("Buffer too short, bufsize ${b.length} read $len");
      }

      while (i < len) {
        try {
          n = await inp.read(b, off + i, len - i);
          if (n < 0) {
            throw SmbIOException("Socket closed while reading");
          }
          if (n == 0) {
            await Future.delayed(Duration(milliseconds: 1));
            retryCount++;
            if (retryCount > maxRetries) {
              throw SmbIOException(
                  "No data available after $maxRetries retries");
            }
            continue;
          }
          i += n;
          retryCount = 0;
        } on SocketException catch (e) {
          throw SmbIOException("Socket error during read: ${e.message}");
        }
      }

      return i;
    } catch (e) {
      if (config.debugPrint) {
        print("Error in readn: ${e.toString()}");
      }
      rethrow;
    }
  }
}

class BufferCacheImpl extends BufferCache {
  final int bufferSize;
  BufferCacheImpl(this.bufferSize);

  @override
  Uint8List getBuffer() {
    return Uint8List(bufferSize);
  }

  @override
  void releaseBuffer(Uint8List buf) {}
}

enum EncryptionAlgorithm {
  CCM(Smb2Constants.AES_CCM_REAL_NONCE_LENGTH),
  GCM(Smb2Constants.AES_GCM_REAL_NONCE_LENGTH);

  final int nonceLength;

  const EncryptionAlgorithm(this.nonceLength);
}
