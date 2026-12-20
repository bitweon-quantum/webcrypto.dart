// Copyright 2026 the webcrypto.dart authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

import 'dart:async';
import 'dart:typed_data';

import 'package:webcrypto/webcrypto.dart';

import '../utils/utils.dart';

List<({String name, Future<void> Function() test})> tests() => [
  (
    name: 'AES-CBC decryptStream emits no plaintext when padding is invalid',
    test: () async {
      final key = await AesCbcSecretKey.importRawKey(List.filled(16, 0));
      final iv = List.filled(16, 0);
      final plaintext = List<int>.generate(48, (i) => 100 + i);
      final ciphertext = await key.encryptBytes(plaintext, iv);
      ciphertext[ciphertext.length - 1] ^= 0x01;

      await _expectNoPlaintextBeforeError(
        key.decryptStream(Stream.value(ciphertext), iv),
        'invalid AES-CBC padding',
      );
    },
  ),
  (
    name:
        'AES-CBC decryptStream emits no plaintext when ciphertext is truncated',
    test: () async {
      final key = await AesCbcSecretKey.importRawKey(List.filled(16, 0));
      final iv = List.filled(16, 0);
      final plaintext = List<int>.generate(64, (i) => i + 1);
      final ciphertext = await key.encryptBytes(plaintext, iv);
      final truncated = Uint8List.fromList(
        ciphertext.sublist(0, ciphertext.length - 1),
      );

      await _expectNoPlaintextBeforeError(
        key.decryptStream(Stream.value(truncated), iv),
        'truncated AES-CBC ciphertext',
      );
    },
  ),
  (
    name:
        'AES-CBC decryptStream emits no plaintext when chunked input has invalid padding',
    test: () async {
      final key = await AesCbcSecretKey.importRawKey(List.filled(16, 0));
      final iv = List.filled(16, 0);
      final plaintext = List<int>.generate(48, (i) => 100 + i);
      final ciphertext = await key.encryptBytes(plaintext, iv);
      ciphertext[ciphertext.length - 1] ^= 0x01;

      await _expectNoPlaintextBeforeError(
        key.decryptStream(_chunked(ciphertext, 3), iv),
        'chunked AES-CBC ciphertext with invalid padding',
      );
    },
  ),
  (
    name:
        'AES-CBC decryptStream emits no plaintext when chunked input is truncated',
    test: () async {
      final key = await AesCbcSecretKey.importRawKey(List.filled(16, 0));
      final iv = List.filled(16, 0);
      final plaintext = List<int>.generate(64, (i) => i + 1);
      final ciphertext = await key.encryptBytes(plaintext, iv);
      final truncated = ciphertext.sublist(0, ciphertext.length - 1);

      await _expectNoPlaintextBeforeError(
        key.decryptStream(_chunked(truncated, 1), iv),
        'chunked truncated AES-CBC ciphertext',
      );
    },
  ),
];

Stream<List<int>> _chunked(List<int> data, int chunkSize) async* {
  for (var offset = 0; offset < data.length; offset += chunkSize) {
    final end = offset + chunkSize < data.length
        ? offset + chunkSize
        : data.length;
    yield data.sublist(offset, end);
  }
}

Future<void> _expectNoPlaintextBeforeError(
  Stream<List<int>> stream,
  String description,
) async {
  final emitted = <int>[];
  Object? error;
  try {
    await for (final chunk in stream) {
      emitted.addAll(chunk);
    }
  } catch (e) {
    error = e;
  }

  check(
    error is OperationError,
    'Expected OperationError for $description, got $error',
  );
  check(
    emitted.isEmpty,
    'decryptStream emitted ${emitted.length} plaintext bytes before '
    'rejecting $description',
  );
}
