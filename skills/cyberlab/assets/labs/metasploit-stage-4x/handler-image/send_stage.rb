#!/usr/bin/env ruby
# frozen_string_literal: false
#
# Metasploit 4.15.0 reverse_tcp STAGER (handler side), wire-format emulator for cyberlab.
#
# This reproduces, from the pinned Metasploit Framework 4.15.0 source, the bytes a 4.15.0
# reverse_tcp handler puts on the wire when it stages a payload:
#
#   * the handler accepts the target's reverse TCP connection, then writes the second stage
#     framed as a 4-byte length prefix followed by the stage bytes
#     (lib/msf/core/payload/stager.rb handle_connection calls the per-architecture
#     handle_intermediate_stage, which writes the prefix; its byte order differs per architecture);
#   * for ARCH_PYTHON the 4.14/4.15 second stage is sent as PLAIN PYTHON SOURCE
#     (lib/msf/core/payload/python/meterpreter_loader.rb reads meterpreter.py and patches it as
#     text). This is the era marker: later Metasploit versions send the Python stage as
#     base64+zlib, which detection rules tuned on current traffic key on (issue #59).
#   * ARCH_PYTHON prefix is BIG-endian: lib/msf/core/payload/python/reverse_tcp.rb
#     handle_intermediate_stage does conn.put([payload.length].pack("N")), and its first-stage stub
#     reads l=struct.unpack('>I',s.recv(4))[0].
#   * ARCH_X86 (windows/meterpreter/reverse_tcp) prefix is LITTLE-endian: lib/msf/core/payload/windows.rb
#     handle_intermediate_stage does conn.put([payload.length].pack('V')) because the stager module
#     (modules/payloads/stagers/windows/reverse_tcp.rb) sets 'RequiresMidstager' => false; the x86
#     block_recv stager reads that DWORD in host (little-endian) byte order, then the raw stage bytes.
#
# SAFETY (references/safety.md rule 2): the staged bytes here are an INERT marker, never a working
# Meterpreter, reverse shell, or runnable shellcode. The trace carries the bytes a detector keys on
# (plain-source Python vs base64, the length-prefix framing), not a working compromise. The target
# side (stub_target.py) reads the stage and exits WITHOUT executing it.

require 'socket'

PORT = Integer(ENV.fetch('STAGE_PORT', '4444'))
MODE = (ARGV[0] || ENV['MODE'] || 'python-stage')

# Inert plain-Python second stage: the 4.14/4.15 plain-source FORM, with no runnable payload.
PYTHON_STAGE = <<~'PY'
  # Metasploit 4.15.0 python/meterpreter stage -- INERT cyberlab lab marker, not a real payload.
  # In Metasploit 4.14/4.15 the Python Meterpreter stage was sent as plain Python SOURCE like this
  # (meterpreter.py opens with these imports); later versions send it compressed and encoded (#59).
  # Nothing here runs: the target reads these bytes and never executes them (references/safety.md).
  import sys
  import struct
  MSF_STAGE_MARKER = "metasploit-4.15.0-python-meterpreter-stage"
  # The configuration constants meterpreter_loader.rb (4.15.0) patches into meterpreter.py as text,
  # with their default datastore values -- plain assignments, as they appear in the 2017 stage:
  DEBUGGING = False
  TRY_TO_FORK = True
  HTTP_CONNECTION_URL = None
  HTTP_PROXY = None
  HTTP_USER_AGENT = None
  PAYLOAD_UUID = '00000000000000000000000000000000'
  SESSION_GUID = '\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00'
  SESSION_COMMUNICATION_TIMEOUT = 300
  SESSION_EXPIRATION_TIMEOUT = 604800
  SESSION_RETRY_TOTAL = 3600
  SESSION_RETRY_WAIT = 10
PY

# Inert Windows x86 stage: a fixed ASCII marker, never shellcode.
WINDOWS_STAGE = ("MSF-4.15.0-WINDOWS-X86-METERPRETER-STAGE (inert cyberlab marker) " * 8).b

# Length-prefix byte order per mode, as in the pinned 4.15.0 source (see the header comment):
# python/reverse_tcp.rb packs 'N' (big-endian); windows.rb packs 'V' (little-endian DWORD).
LENGTH_PACK = { 'python-stage' => 'N', 'windows-stage' => 'V' }.freeze

def stage_for(mode)
  case mode
  when 'python-stage'  then PYTHON_STAGE.b
  when 'windows-stage' then WINDOWS_STAGE
  else nil
  end
end

server = TCPServer.new('0.0.0.0', PORT)
$stdout.sync = true
puts "Metasploit 4.15.0 reverse_tcp handler emulator listening on #{PORT} (mode #{MODE})"

stage = MODE == 'benign' ? nil : stage_for(MODE)
abort("unknown mode: #{MODE}") if MODE != 'benign' && stage.nil?

# Serve each connection, then keep listening: the handler stays up (like a real listener) so the
# capture sidecar, which shares this container's network namespace, is torn down by cyberlab rather
# than by the handler exiting mid-run. cyberlab gates the run on the target (generator), not here.
loop do
  client = server.accept
  if MODE == 'benign'
    # An ordinary short request/response on the same port: no stage, no length-prefix framing.
    client.recv(4096)
    client.write("HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok")
    client.close
    puts 'benign mode: answered one ordinary request, no stage sent'
  else
    # Metasploit does not send a UUID for the default python/windows reverse_tcp stagers
    # (include_send_uuid == false), so the handler writes the framed stage straight away.
    client.write([stage.bytesize].pack(LENGTH_PACK.fetch(MODE)))   # 4-byte length prefix, per-arch byte order
    client.write(stage)
    client.flush
    client.close
    puts "sent #{MODE}: #{stage.bytesize}-byte stage, length-prefixed (Metasploit 4.15.0 form)"
  end
end
