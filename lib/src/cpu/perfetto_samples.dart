import 'dart:convert';
import 'dart:typed_data';

import 'cpu_profile.dart';

/// A function as a Perfetto trace of CPU samples describes it.
final class PerfettoFunction {
  const PerfettoFunction(this.name, this.path);

  /// Qualified by class and enclosing function, as in [CpuFunction.name].
  final String name;

  /// The defining file, resolved: `file:///...` on the machine that built
  /// the app. Null for code that is not Dart.
  final String? path;
}

/// The CPU samples in an answer to `getPerfettoCpuSamples`.
///
/// The VM answers `getCpuSamples` with a JSON object of more than a
/// kilobyte for every function in the program, sampled or not. Here the
/// same functions are a name and a number each, which makes the answer of a
/// large app up to forty times smaller. Only the functions on a stack are
/// decoded.
final class PerfettoSamples {
  const PerfettoSamples({required this.functions, required this.samples});

  /// Reads a serialized Perfetto `Trace`. Throws a [FormatException] when
  /// [trace] is not one, or refers to something it does not contain.
  ///
  /// The trace of a large app names hundreds of thousands of functions, so it
  /// is read in one pass, and no text is decoded before a stack is known to
  /// need it.
  factory PerfettoSamples.decode(Uint8List trace) {
    final decoder = _Decoder(trace)..readTrace();
    final indexes = <int, int>{};
    final functions = <PerfettoFunction>[];
    int indexOf(int frameId) => indexes.putIfAbsent(frameId, () {
      final frame = decoder.frames[frameId] ?? _missing('frame', frameId);
      final name =
          decoder.names[frame >>> 32] ?? _missing('name', frame >>> 32);
      final path = decoder.paths[decoder.mappings[frame & _low]];
      functions.add(
        PerfettoFunction(
          decoder.text(name),
          path == null ? null : decoder.text(path),
        ),
      );
      return functions.length - 1;
    });
    return PerfettoSamples(
      samples: [
        for (final (:timestampUs, :stack) in decoder.sampled)
          CpuSample(timestampUs, [
            // Perfetto lists a stack from its root.
            for (final frame
                in (decoder.stacks[stack] ?? _missing('stack', stack)).reversed)
              indexOf(frame),
          ]),
      ],
      functions: functions,
    );
  }

  final List<PerfettoFunction> functions;

  /// Their stacks are indexes into [functions], innermost frame first.
  final List<CpuSample> samples;

  static Never _missing(String what, int id) =>
      throw FormatException('The trace refers to $what $id and has none.');

  /// The lower half of two numbers kept in one.
  static const _low = 0xffffffff;
}

/// Reads the interned data and the samples of a trace.
///
/// Interned data: a packet names a string, a frame or a stack once, by a
/// number that later packets refer to. Those numbers fit 32 bits, so a pair
/// of them, or the two ends of a text, is kept as one integer.
final class _Decoder {
  _Decoder(this._bytes);

  final Uint8List _bytes;
  int _at = 0;

  /// Where the text of each function name and each path is.
  final names = <int, int>{};
  final paths = <int, int>{};

  /// The path of each mapping, and the name and mapping of each frame.
  final mappings = <int, int>{};
  final frames = <int, int>{};
  final stacks = <int, List<int>>{};
  final sampled = <({int timestampUs, int stack})>[];

  // Field numbers of the Perfetto messages the Dart VM writes, from
  // https://github.com/google/perfetto/tree/main/protos/perfetto/trace.
  // A tag is a field number and, in its three lowest bits, how the value is
  // written.
  static const _varint = 0;
  static const _fixed64 = 1;
  static const _delimited = 2;
  static const _fixed32 = 5;
  static const _tracePacket = 1 << 3 | _delimited;
  static const _packetTimestamp = 8 << 3 | _varint;
  static const _packetInternedData = 12 << 3 | _delimited;
  static const _packetPerfSample = 66 << 3 | _delimited;
  static const _sampleCallstack = 4 << 3 | _varint;
  static const _internedFunctionNames = 5 << 3 | _delimited;
  static const _internedFrames = 6 << 3 | _delimited;
  static const _internedCallstacks = 7 << 3 | _delimited;
  static const _internedMappingPaths = 17 << 3 | _delimited;
  static const _internedMappings = 19 << 3 | _delimited;
  static const _iid = 1 << 3 | _varint;
  static const _internedString = 2 << 3 | _delimited;
  static const _frameFunctionName = 2 << 3 | _varint;
  static const _frameMapping = 3 << 3 | _varint;
  static const _callstackFrames = 2;
  static const _mappingPath = 7;

  String text(int ends) => utf8.decode(
    Uint8List.sublistView(_bytes, ends >>> 32, ends & PerfettoSamples._low),
    allowMalformed: true,
  );

  void readTrace() {
    final end = _bytes.length;
    while (_at < end) {
      final tag = _number(end);
      if (tag == _tracePacket) {
        _readPacket(_endOfField(end));
      } else {
        _skip(tag, end);
      }
    }
  }

  void _readPacket(int end) {
    var timestampNs = 0;
    int? stack;
    while (_at < end) {
      final tag = _number(end);
      switch (tag) {
        case _packetTimestamp:
          timestampNs = _number(end);
        case _packetInternedData:
          _readInternedData(_endOfField(end));
        case _packetPerfSample:
          final sampleEnd = _endOfField(end);
          while (_at < sampleEnd) {
            final field = _number(sampleEnd);
            if (field == _sampleCallstack) {
              stack ??= _number(sampleEnd);
            } else {
              _skip(field, sampleEnd);
            }
          }
        default:
          _skip(tag, end);
      }
    }
    if (stack != null) {
      sampled.add((timestampUs: timestampNs ~/ 1000, stack: stack));
    }
  }

  void _readInternedData(int end) {
    while (_at < end) {
      final tag = _number(end);
      switch (tag) {
        case _internedFunctionNames:
          _readText(names, _endOfField(end));
        case _internedMappingPaths:
          _readText(paths, _endOfField(end));
        case _internedMappings:
          final entryEnd = _endOfField(end);
          var id = 0;
          int? path;
          while (_at < entryEnd) {
            final field = _number(entryEnd);
            if (field == _iid) {
              id = _number(entryEnd);
            } else if (field >> 3 == _mappingPath && path == null) {
              path = _numbers(field, entryEnd).firstOrNull;
            } else {
              _skip(field, entryEnd);
            }
          }
          mappings[id] = path ?? 0;
        case _internedFrames:
          final entryEnd = _endOfField(end);
          var id = 0, name = 0, mapping = 0;
          while (_at < entryEnd) {
            final field = _number(entryEnd);
            switch (field) {
              case _iid:
                id = _number(entryEnd);
              case _frameFunctionName:
                name = _number(entryEnd);
              case _frameMapping:
                mapping = _number(entryEnd);
              default:
                _skip(field, entryEnd);
            }
          }
          frames[id] = name << 32 | mapping;
        case _internedCallstacks:
          final entryEnd = _endOfField(end);
          var id = 0;
          final stack = <int>[];
          while (_at < entryEnd) {
            final field = _number(entryEnd);
            if (field == _iid) {
              id = _number(entryEnd);
            } else if (field >> 3 == _callstackFrames) {
              stack.addAll(_numbers(field, entryEnd));
            } else {
              _skip(field, entryEnd);
            }
          }
          stacks[id] = stack;
        default:
          _skip(tag, end);
      }
    }
  }

  /// An interned string: where its text is, under its number.
  void _readText(Map<int, int> into, int end) {
    var id = 0;
    var ends = _at << 32 | _at;
    while (_at < end) {
      final field = _number(end);
      if (field == _iid) {
        id = _number(end);
      } else if (field == _internedString) {
        final textEnd = _endOfField(end);
        ends = _at << 32 | textEnd;
        _at = textEnd;
      } else {
        _skip(field, end);
      }
    }
    into[id] = ends;
  }

  /// The values of a repeated number, whether each has a field or all are
  /// packed in one.
  List<int> _numbers(int tag, int end) {
    if (tag & 7 == _varint) return [_number(end)];
    if (tag & 7 != _delimited) {
      _skip(tag, end);
      return const [];
    }
    final packedEnd = _endOfField(end);
    return [for (; _at < packedEnd;) _number(packedEnd)];
  }

  int _number(int end) {
    var value = 0;
    for (var shift = 0; shift < 64 && _at < end; shift += 7) {
      final byte = _bytes[_at++];
      value |= (byte & 0x7f) << shift;
      if (byte < 0x80) return value;
    }
    throw const FormatException('A protocol buffer number does not end.');
  }

  /// Where the field that begins here with its length ends, inside [end].
  int _endOfField(int end) {
    final length = _number(end);
    if (length < 0 || length > end - _at) {
      throw const FormatException('A protocol buffer field is cut short.');
    }
    return _at + length;
  }

  /// Passes over the value of the field with [tag].
  void _skip(int tag, int end) {
    switch (tag & 7) {
      case _varint:
        _number(end);
      case _fixed64:
        _move(8, end);
      case _delimited:
        _at = _endOfField(end);
      case _fixed32:
        _move(4, end);
      case final type:
        throw FormatException('Unknown protocol buffer wire type $type.');
    }
  }

  void _move(int length, int end) {
    if (length > end - _at) {
      throw const FormatException('A protocol buffer field is cut short.');
    }
    _at += length;
  }
}
