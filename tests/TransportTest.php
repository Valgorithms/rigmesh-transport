<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Transport\Tests;

use PHPUnit\Framework\TestCase;
use React\EventLoop\StreamSelectLoop;
use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkScope;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\TrustStore;
use Valgorithms\Rigmesh\Transport\BluetoothTransport;
use Valgorithms\Rigmesh\Transport\Discovery\RouterCapabilityProbe;
use Valgorithms\Rigmesh\Transport\Discovery\WifiTelemetryParser;
use Valgorithms\Rigmesh\Transport\LocalTransport;
use Valgorithms\Rigmesh\Transport\Runtime\SignalController;
use Valgorithms\Rigmesh\Transport\SimImpairmentTransport;
use Valgorithms\Rigmesh\Transport\SimProfile;
use Valgorithms\Rigmesh\Transport\TcpTransportClient;
use Valgorithms\Rigmesh\Transport\TcpTransportServer;

final class TransportTest extends TestCase
{
    public function testLocalTransportRoundTrip(): void
    {
        $transport = new LocalTransport(
            static fn (Frame $req): Frame => new Frame(['op' => 'pong', 'echo' => $req->header['op']], $req->payload),
            OsEnvironment::Windows,
            Provenance::Measured,
        );

        $reply = null;
        $transport->sendFrame(new Frame(['op' => 'ping'], 'abc'))->then(static function (Frame $f) use (&$reply): void {
            $reply = $f;
        });

        self::assertInstanceOf(Frame::class, $reply);
        self::assertSame('pong', $reply->header['op']);
        self::assertSame('abc', $reply->payload);
        self::assertSame('local', $transport->linkInfo()->kind);
    }

    public function testEncryptedTcpTransportRoundTripAndUntrustedRejection(): void
    {
        $loop = new StreamSelectLoop();
        $serverId = DeviceIdentity::generate();
        $trustedClientId = DeviceIdentity::generate();
        $rogueClientId = DeviceIdentity::generate();

        $serverTrust = new TrustStore();
        $serverTrust->trust($trustedClientId->publicKey, 'desktop', [CapabilityScope::Compute]);

        $clientTrust = new TrustStore();
        $clientTrust->trust($serverId->publicKey, 'laptop', [CapabilityScope::Compute]);

        $seenPeer = null;
        $server = new TcpTransportServer(
            $serverId,
            $serverTrust,
            static function (Frame $req, string $remotePeerId) use (&$seenPeer): Frame {
                $seenPeer = $remotePeerId;

                return new Frame(['op' => 'result'], strtoupper($req->payload));
            },
            $loop,
        );
        $uri = $server->listen('127.0.0.1:0');

        $goodClient = new TcpTransportClient($uri, $trustedClientId, $clientTrust, 3.0, $loop);
        $rogueClient = new TcpTransportClient($uri, $rogueClientId, $clientTrust, 3.0, $loop);

        $goodReply = null;
        $rogueErr = null;

        $goodClient->sendFrame(new Frame(['op' => 'run'], 'hello-npu'))->then(static function (Frame $f) use (&$goodReply): void {
            $goodReply = $f;
        });
        $rogueClient->sendFrame(new Frame(['op' => 'run'], 'nope'))->then(null, static function (\Throwable $e) use (&$rogueErr): void {
            $rogueErr = $e->getMessage();
        });

        $loop->addTimer(0.25, static function () use ($server, $loop): void {
            $server->close();
            $loop->stop();
        });
        $loop->run();

        self::assertInstanceOf(Frame::class, $goodReply);
        self::assertSame('HELLO-NPU', $goodReply->payload);
        self::assertSame($trustedClientId->peerId, $seenPeer);
        self::assertIsString($rogueErr);
        self::assertStringContainsString('not trusted', $rogueErr);
    }

    public function testSimImpairmentTransportPresetsAndCutBehavior(): void
    {
        $presets = SimProfile::presets();
        self::assertArrayHasKey('wifi_7_6ghz_strong', $presets);
        self::assertArrayHasKey('wifi_6e_6ghz_strong', $presets);
        self::assertArrayHasKey('wifi_5ghz_weak', $presets);
        self::assertArrayHasKey('wifi_24ghz_weak', $presets);
        self::assertArrayHasKey('bluetooth_pan', $presets);
        self::assertArrayHasKey('bluetooth_rfcomm', $presets);
        self::assertSame(NetworkScope::Bluetooth, $presets['bluetooth_pan']->toLinkInfo()->networkScope);
        self::assertSame(NetworkScope::Bluetooth, $presets['bluetooth_rfcomm']->toLinkInfo()->networkScope);

        $local = new LocalTransport(static fn (Frame $f): Frame => new Frame(['ok' => true], $f->payload));
        $sim = new SimImpairmentTransport($local, $presets['wifi_6e_6ghz_strong'], seed: 7, realSleep: false);

        self::assertSame(Provenance::Simulated, $sim->linkInfo()->provenance);
        self::assertSame('6', $sim->linkInfo()->bandGhz);

        $okReply = null;
        $sim->sendFrame(new Frame(['op' => 'echo'], 'data'))->then(static function (Frame $f) use (&$okReply): void {
            $okReply = $f;
        });
        self::assertInstanceOf(Frame::class, $okReply);
        self::assertGreaterThan(0.0, $sim->lastSyntheticRttMs());

        $sim->setCut(true);
        $cutError = null;
        $sim->sendFrame(new Frame(['op' => 'echo'], 'data'))->then(null, static function (\Throwable $e) use (&$cutError): void {
            $cutError = $e->getMessage();
        });
        self::assertStringContainsString('disconnected', (string) $cutError);
    }

    public function testWifiTelemetryParserStripsSsidsBssidsAndMacs(): void
    {
        $netshInterface = <<<'TXT'
    Name                   : Wi-Fi
    State                  : connected
    SSID                   : SecretHomeNetwork
    BSSID                  : aa:bb:cc:dd:ee:ff
    Radio type             : 802.11ax
    Band                   : 6 GHz
    Channel                : 197
    Receive rate (Mbps)    : 2402
    Transmit rate (Mbps)   : 2402
    Signal                 : 92%
TXT;

        $winInfo = WifiTelemetryParser::parseWindowsNetshInterface($netshInterface);
        self::assertNotNull($winInfo);
        self::assertSame('6', $winInfo->bandGhz);
        self::assertSame(6935, $winInfo->frequencyMhz);
        self::assertSame('802.11ax', $winInfo->phyStandard);
        self::assertSame(92, $winInfo->signalPercent);
        $json = (string) json_encode($winInfo->toArray());
        self::assertStringNotContainsString('SecretHomeNetwork', $json);
        self::assertStringNotContainsString('aa:bb:cc:dd:ee:ff', $json);

        $netshDrivers = <<<'TXT'
    Radio types supported     : 802.11b 802.11g 802.11n 802.11a 802.11ac 802.11ax 802.11be
    Number of supported bands : 3
                                2.4 GHz [ 0 MHz - 0 MHz]
                                5 GHz [ 0 MHz - 0 MHz]
                                6 GHz [ 0 MHz - 0 MHz]
TXT;
        $caps = WifiTelemetryParser::parseWindowsNetshDriverCapabilities($netshDrivers);
        self::assertTrue($caps['wifi7_capable']);
        self::assertSame(['2.4', '5', '6'], $caps['bands_ghz']);

        $iwOutput = <<<'TXT'
Connected to 11:22:33:44:55:66 (on wlan0)
	SSID: AnotherPrivateNet
	freq: 7015
	signal: -51 dBm
	tx bitrate: 2882.4 MBit/s 320MHz EHT-MCS 11
TXT;
        $linuxInfo = WifiTelemetryParser::parseLinuxIwLink($iwOutput);
        self::assertNotNull($linuxInfo);
        self::assertSame('6', $linuxInfo->bandGhz);
        self::assertSame(7015, $linuxInfo->frequencyMhz);
        self::assertSame('802.11be', $linuxInfo->phyStandard);
        self::assertSame(320, $linuxInfo->channelWidthMhz);
        self::assertSame(-51, $linuxInfo->rssiDbm);
        $linuxJson = (string) json_encode($linuxInfo->toArray());
        self::assertStringNotContainsString('AnotherPrivateNet', $linuxJson);
        self::assertStringNotContainsString('11:22:33:44:55:66', $linuxJson);
    }

    public function testRouterProbeBluetoothAndSignalController(): void
    {
        $probe = RouterCapabilityProbe::summarizeSsdpResponses([
            "HTTP/1.1 200 OK\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nLOCATION: http://192.168.0.1:49152/desc.xml\r\n",
        ]);
        self::assertTrue($probe['upnp_igd_available']);

        self::assertFalse(BluetoothTransport::isSupportedOnHost(OsEnvironment::Wsl2, false));
        self::assertTrue(BluetoothTransport::isSupportedOnHost(OsEnvironment::Android));
        self::assertTrue(BluetoothTransport::isValidUuid(BluetoothTransport::RIGMESH_SPP_UUID));
        self::assertFalse(BluetoothTransport::isValidUuid('not-a-uuid'));
        self::assertSame('AA:BB:CC:DD:EE:FF', BluetoothTransport::normalizeMac('aa-bb-cc-dd-ee-ff'));
        self::assertNull(BluetoothTransport::normalizeMac('zz:bb:cc:dd:ee:ff'));
        self::assertSame('[REDACTED_MAC]', BluetoothTransport::redactMac('aa:bb:cc:dd:ee:ff'));
        self::assertTrue(BluetoothTransport::isValidRfcommChannel(1));
        self::assertTrue(BluetoothTransport::isValidRfcommChannel(30));
        self::assertFalse(BluetoothTransport::isValidRfcommChannel(0));
        self::assertFalse(BluetoothTransport::isValidRfcommChannel(31));

        $winBt = BluetoothTransport::parseWindowsAdapterSummary(
            "Name                         Status       LinkSpeed\r\nBluetooth Network Connection Up           3 Mbps\r\n"
        );
        self::assertTrue($winBt['bluetooth_pan_up']);
        self::assertSame(3.0, $winBt['link_speed_mbps']);
        self::assertSame(1, $winBt['adapter_count']);

        $linuxBt = BluetoothTransport::parseLinuxBluetoothSysfs(['hci0', 'hci0:12'], ['eth0', 'bnep0']);
        self::assertSame(1, $linuxBt['controller_count']);
        self::assertSame(['bnep0'], $linuxBt['pan_interfaces']);
        self::assertTrue($linuxBt['rfcomm_capable']);

        $btUnavailable = new BluetoothTransport(null, available: false, osEnv: OsEnvironment::Wsl2);
        self::assertSame(NetworkScope::Bluetooth, $btUnavailable->linkInfo()->networkScope);
        $btErr = null;
        $btUnavailable->sendFrame(new Frame(['op' => 'ping']))->then(null, static function (\Throwable $e) use (&$btErr): void {
            $btErr = $e->getMessage();
        });
        self::assertStringContainsString('not available', (string) $btErr);

        $btMock = new BluetoothTransport(static fn (Frame $f): Frame => new Frame(['ok' => true]), available: true, osEnv: OsEnvironment::Windows, provenance: Provenance::Simulated);
        $btOk = null;
        $btMock->sendFrame(new Frame(['op' => 'ping']))->then(static function (Frame $f) use (&$btOk): void {
            $btOk = $f->header['ok'];
        });
        self::assertTrue($btOk);

        $sig = new SignalController();
        $reasons = [];
        $sig->onShutdown(static function (string $why) use (&$reasons): void {
            $reasons[] = $why;
        });
        $sig->triggerShutdown('discord-stop');
        $sig->triggerShutdown('duplicate');
        self::assertSame(['discord-stop'], $reasons);
        self::assertTrue($sig->isTriggered());
    }
}
