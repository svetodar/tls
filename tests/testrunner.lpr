{ SPDX-License-Identifier: Apache-2.0 }
program testrunner;
{ Unit tests for the tls library (fpcunit). Run with `make test`. }

{$mode objfpc}{$H+}

uses
  {The in-memory server handshake tests run TTLS12Client and TTLS12Server
    against each other in two threads, so the RTL must be thread-aware; on
    Unix that unit is cthreads and it has to come first.}
  {$IFDEF UNIX}cthreads,{$ENDIF}
  consoletestrunner,
  test_bn,
  test_rand,
  test_sha2,
  test_aes,
  test_chacha,
  test_rsa,
  test_ec,
  test_x25519,
  test_dh,
  test_asn1,
  test_x509,
  test_certverify,
  test_privkey,
  test_tls12,
  test_tls13,
  test_tls12server,
  test_tls13server,
  test_tls12_e2e,
  test_tls13_e2e,
  test_roottable,
  test_roots,
  test_tlssocket,
  {Layer-4 server socket: listener + session, driven over a real loopback
    socket by the library's own clients, so this suite needs threads too.}
  test_tlsserversocket,
  {Task 25 (stage S5): the server driven over a loopback socket by `openssl
    s_client`, plus library-client/server rounds run in worker threads.}
  test_server_e2e,
  {Task 27 (stage S7): the transport-independent HTTP/1.1 core (in-memory
    tests) and the HTTP server layer driven over a real loopback socket by
    the library's own TLS client, so this suite needs threads too.}
  test_httpcore,
  test_httpserver;
var
  App: TTestRunner;

begin
  App := TTestRunner.Create(nil);
  try
    App.Initialize;
    App.Title := 'tls tests';
    App.Run;
  finally
    App.Free;
  end;
end.
