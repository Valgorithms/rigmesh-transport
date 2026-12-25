<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Transport\Tests;

use InvalidArgumentException;
use PHPUnit\Framework\TestCase;
use React\EventLoop\StreamSelectLoop;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Transport\Wan\BlindRelayServer;
use Valgorithms\Rigmesh\Transport\Wan\EndpointAddress;
use Valgorithms\Rigmesh\Transport\Wan\EndpointRoamer;
use Valgorithms\Rigmesh\Transport\Wan\RelayFailoverController;

final class EndpointRoamerAndFailoverTest extends TestCase
{
    public function testEndpointAddressIpv4Ipv6HostnameAndRejections(): void
    {
        $v4 = EndpointAddress::parse('192.0.2.10:45120');
        self::assertSame('ipv4', $v4->family());
        self::assertSame('192.0.2.10', $v4->host);
        self::assertSame(45120, $v4->port);
        self::assertSame('192.0.2.10:45120', $v4->format());
        self::assertFalse($v4->isLoopback());

        $v4Loop = EndpointAddress::parse('127.0.0.1:45120');
        self::assertTrue($v4Loop->isLoopback());
        self::assertSame('127.0.0.1:0', EndpointAddress::parse('127.0.0.1:0', allowPortZero: true)->format());

        $v6Loop = EndpointAddress::parse('[::1]:45120');
        self::assertSame('ipv6', $v6Loop->family());
        self::assertSame('::1', $v6Loop->host);
        self::assertSame('[::1]:45120', $v6Loop->format());
        self::assertTrue($v6Loop->isLoopback());

        $v6Norm = EndpointAddress::parse('[2001:0DB8::0001]:45120');
        self::assertSame('ipv6', $v6Norm->family());
        self::assertSame('[2001:db8::1]:45120', $v6Norm->format());
        self::assertFalse($v6Norm->isLoopback());
        self::assertTrue($v6Norm->equals(EndpointAddress::parse('[2001:db8::1]:45120')));

        $v6Mapped = EndpointAddress::parse('[::ffff:127.0.0.1]:45120');
        self::assertTrue($v6Mapped->isLoopback());

        $host = EndpointAddress::parse('Relay.Example.Test:45120');
        self::assertSame('hostname', $host->family());
        self::assertSame('relay.example.test:45120', $host->format());
        self::assertFalse($host->isLoopback());
        self::assertTrue(EndpointAddress::parse('localhost:45120')->isLoopback());

        $invalidInputs = [
            '',
            '2001:db8::1:45120',
            '::1:45120',
            '::1',
            '[::1]',
            '[::1]:',
            '[192.0.2.10]:45120',
            '[not-ipv6]:45120',
            '[fe80::1%eth0]:45120',
            '192.0.2.10',
            '192.0.2.10:0',
            '192.0.2.10:65536',
            '192.0.2.10:-1',
            '192.0.2.10:abc',
            'tcp://127.0.0.1:45120',
            'udp://[::1]:45120',
            "192.0.2.10:45120\n",
            "192.0.2.10\x00:45120",
            '192.0.2.10: 45120',
            '999.999.999.999:45120',
            'bad host:45120',
        ];

        foreach ($invalidInputs as $bad) {
            try {
                EndpointAddress::parse($bad);
                self::fail("Expected InvalidArgumentException for '{$bad}'.");
            } catch (InvalidArgumentException) {
                self::addToAssertionCount(1);
            }
        }
    }

    public function testEndpointRoamerMonotonicSequenceNonceRateLimitAndSanitizedSummary(): void
    {
        $peer = DeviceIdentity::generate();
        $other = DeviceIdentity::generate();
        $roamer = new EndpointRoamer(maxTransitionsPerWindow: 2, windowSeconds: 10.0);

        $ep1 = EndpointAddress::parse('192.0.2.10:45120');
        $ep2 = EndpointAddress::parse('[2001:db8::1]:45121');
        $ep3 = EndpointAddress::parse('198.51.100.25:45122');
        $ep4 = EndpointAddress::parse('203.0.113.44:45123');

        $roamer->registerPeer($peer->peerId, $ep1, initialSeq: 1, now: 100.0);

        // Unknown peer rejected
        $unknown = $roamer->updateEndpoint($other->peerId, $ep2, 1, 'nonce-u1', true, 100.1);
        self::assertFalse($unknown['accepted']);
        self::assertSame('unknown_peer', $unknown['reason']);

        // Forged signature rejected
        $badSig = $other->sign(EndpointRoamer::canonicalTranscript($peer->peerId, $ep2, 2, 'nonce-forged'));
        $forged = $roamer->updateSignedEndpoint($peer->peerId, $ep2, 2, 'nonce-forged', $badSig, $peer->publicKey, 100.2);
        self::assertFalse($forged['accepted']);
        self::assertSame('unauthenticated', $forged['reason']);
        self::assertTrue($roamer->currentEndpoint($peer->peerId)?->equals($ep1));

        // Valid signed roam IPv4 -> IPv6 succeeds and preserves peer identity
        $sig2 = $peer->sign(EndpointRoamer::canonicalTranscript($peer->peerId, $ep2, 2, 'nonce-secret-2'));
        $roam2 = $roamer->updateSignedEndpoint($peer->peerId, $ep2, 2, 'nonce-secret-2', $sig2, $peer->publicKey, 101.0);
        self::assertTrue($roam2['accepted']);
        self::assertTrue($roam2['changed']);
        self::assertTrue($roam2['family_changed']);
        self::assertSame('ipv4', $roam2['from_family']);
        self::assertSame('ipv6', $roam2['to_family']);
        self::assertTrue($roamer->currentEndpoint($peer->peerId)?->equals($ep2));

        // Equal/lower sequence rejected
        $stale = $roamer->updateEndpoint($peer->peerId, $ep3, 2, 'nonce-3', true, 102.0);
        self::assertFalse($stale['accepted']);
        self::assertSame('stale_sequence', $stale['reason']);

        // Replayed nonce rejected even with higher seq
        $replay = $roamer->updateEndpoint($peer->peerId, $ep3, 3, 'nonce-secret-2', true, 102.5);
        self::assertFalse($replay['accepted']);
        self::assertSame('replayed_nonce', $replay['reason']);

        // Second roam within window succeeds (hits maxTransitionsPerWindow = 2)
        $roam3 = $roamer->updateEndpoint($peer->peerId, $ep3, 3, 'nonce-3', true, 103.0);
        self::assertTrue($roam3['accepted']);
        self::assertTrue($roam3['changed']);

        // Unchanged keepalive with higher seq succeeds without consuming transition budget
        $keepalive = $roamer->updateEndpoint($peer->peerId, $ep3, 4, 'nonce-4', true, 103.5);
        self::assertTrue($keepalive['accepted']);
        self::assertFalse($keepalive['changed']);
        self::assertSame('unchanged', $keepalive['reason']);

        // Third actual transition inside 10s window is rate-limited
        $limited = $roamer->updateEndpoint($peer->peerId, $ep4, 5, 'nonce-5', true, 105.0);
        self::assertFalse($limited['accepted']);
        self::assertSame('rate_limited', $limited['reason']);
        self::assertTrue($roamer->currentEndpoint($peer->peerId)?->equals($ep3));

        // After sliding window advances past 101.0, seq 5 retry succeeds
        $afterWindow = $roamer->updateEndpoint($peer->peerId, $ep4, 5, 'nonce-5', true, 111.5);
        self::assertTrue($afterWindow['accepted']);
        self::assertTrue($afterWindow['changed']);
        self::assertTrue($roamer->currentEndpoint($peer->peerId)?->equals($ep4));

        // Summary and transition records must never leak raw IPs or nonces
        $summary = $roamer->summary();
        self::assertSame(1, $summary['peer_count']);
        self::assertSame(3, $summary['accepted_transitions']);
        self::assertSame(2, $summary['family_switches']);
        $json = json_encode($summary, JSON_THROW_ON_ERROR);
        foreach (['192.0.2.10', '2001:db8::1', '198.51.100.25', '203.0.113.44', 'nonce-secret-2', 'nonce-5'] as $sensitive) {
            self::assertStringNotContainsString($sensitive, $json);
        }
    }

    public function testRelayFailoverPromotionBoundedProbingRecoveryAndCooldown(): void
    {
        $ctrl = new RelayFailoverController(
            lossThreshold: 3,
            highRttThreshold: 2,
            maxRttMs: 120.0,
            probeIntervalSeconds: 2.0,
            maxProbesPerEpoch: 4,
            recoverySuccessThreshold: 2,
            cooldownSeconds: 10.0,
        );

        self::assertTrue($ctrl->isDirect());

        // Healthy sample resets consecutive losses
        self::assertFalse($ctrl->recordDirectLoss(1.0));
        self::assertFalse($ctrl->recordDirectLoss(2.0));
        self::assertFalse($ctrl->recordDirectSample(25.0, 3.0));
        self::assertFalse($ctrl->recordDirectLoss(4.0));
        self::assertTrue($ctrl->isDirect());

        // 3 consecutive losses promote direct -> relay at t=7.0
        self::assertFalse($ctrl->recordDirectLoss(5.0));
        self::assertTrue($ctrl->recordDirectLoss(7.0));
        self::assertTrue($ctrl->isRelayed());

        // Probe interval respected (first probe after 2.0s at t=9.0)
        self::assertFalse($ctrl->shouldSendProbe(8.0));
        self::assertTrue($ctrl->markProbeSent(9.0));
        self::assertFalse($ctrl->shouldSendProbe(10.0));

        // Two successful probes before cooldown (t=17.0) do NOT demote yet (cooldown ends at 17.0)
        self::assertFalse($ctrl->recordProbeResult(true, 30.0, 9.5));
        self::assertTrue($ctrl->markProbeSent(11.0));
        self::assertFalse($ctrl->recordProbeResult(true, 32.0, 11.5));
        self::assertTrue($ctrl->isRelayed());

        // High RTT probe resets streak
        self::assertTrue($ctrl->markProbeSent(13.0));
        self::assertFalse($ctrl->recordProbeResult(true, 250.0, 13.5));

        // 4th probe exhausts budget
        self::assertTrue($ctrl->markProbeSent(15.0));
        self::assertTrue($ctrl->isProbeBudgetExhausted());
        self::assertFalse($ctrl->shouldSendProbe(20.0));
        self::assertFalse($ctrl->recordProbeResult(true, 28.0, 15.5)); // streak=1

        // Re-arming budget (e.g. after endpoint roam) allows final recovery probe after cooldown
        $ctrl->resetProbeBudget();
        self::assertFalse($ctrl->isProbeBudgetExhausted());
        self::assertTrue($ctrl->markProbeSent(17.5));
        self::assertFalse($ctrl->recordProbeResult(true, 22.0, 17.5)); // streak=1 after reset
        self::assertTrue($ctrl->markProbeSent(19.5));
        self::assertTrue($ctrl->recordProbeResult(true, 20.0, 19.5)); // streak=2 & cooldown elapsed
        self::assertTrue($ctrl->isDirect());

        // Cooldown prevents immediate re-promotion flapping after demotion at t=19.5
        self::assertFalse($ctrl->recordDirectSample(300.0, 20.0));
        self::assertFalse($ctrl->recordDirectSample(320.0, 21.0));
        self::assertTrue($ctrl->isDirect());

        // After cooldown expires at t=29.5, next high RTT spike promotes direct -> relay
        self::assertTrue($ctrl->recordDirectSample(310.0, 30.0));
        self::assertTrue($ctrl->isRelayed());

        $summary = $ctrl->summary();
        self::assertSame(2, $summary['promotion_count']);
        self::assertSame(1, $summary['demotion_count']);
        self::assertCount(3, $summary['transitions']);
    }

    public function testBlindRelayServerConfigValidationAndIdlePrune(): void
    {
        $loop = new StreamSelectLoop();
        $relay = new BlindRelayServer(loop: $loop, maxSessions: 16, idleTtlSeconds: 60);
        self::assertSame(16, $relay->maxSessions());
        self::assertSame(60, $relay->idleTtlSeconds());
        self::assertSame(0, $relay->pruneIdleSessions());
        $relay->close();

        try {
            new BlindRelayServer(loop: $loop, maxSessions: 0);
            self::fail('Expected InvalidArgumentException for maxSessions=0.');
        } catch (InvalidArgumentException) {
            self::addToAssertionCount(1);
        }

        try {
            new BlindRelayServer(loop: $loop, idleTtlSeconds: 0);
            self::fail('Expected InvalidArgumentException for idleTtlSeconds=0.');
        } catch (InvalidArgumentException) {
            self::addToAssertionCount(1);
        }
    }

    public function testRelayCliHelpAndInvalidOptionSmoke(): void
    {
        $bin = dirname(__DIR__) . '/bin/rigmesh-relay';
        self::assertFileExists($bin);

        [$helpExit, $helpOut, $helpErr] = $this->runCli([PHP_BINARY, $bin, '--help']);
        self::assertSame(0, $helpExit, $helpErr);
        self::assertStringContainsString('Usage: rigmesh-relay', $helpOut);
        self::assertStringContainsString('--listen', $helpOut);
        self::assertStringContainsString('--max-sessions', $helpOut);
        self::assertStringContainsString('--idle-ttl', $helpOut);
        self::assertStringContainsString('--json-ready', $helpOut);

        [$badExit, , $badErr] = $this->runCli([PHP_BINARY, $bin, '--listen', '2001:db8::1:45120']);
        self::assertSame(2, $badExit);
        self::assertStringContainsString('Invalid --listen', $badErr);

        [$unknownExit, , $unknownErr] = $this->runCli([PHP_BINARY, $bin, '--bogus-flag']);
        self::assertSame(2, $unknownExit);
        self::assertStringContainsString('Unknown option', $unknownErr);
    }

    /**
     * @param list<string> $command
     * @return array{0: int, 1: string, 2: string}
     */
    private function runCli(array $command): array
    {
        $descriptors = [
            0 => ['pipe', 'r'],
            1 => ['pipe', 'w'],
            2 => ['pipe', 'w'],
        ];
        $proc = proc_open($command, $descriptors, $pipes);
        self::assertIsResource($proc);
        fclose($pipes[0]);
        $stdout = (string) stream_get_contents($pipes[1]);
        $stderr = (string) stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        $exitCode = proc_close($proc);

        return [$exitCode, $stdout, $stderr];
    }
}
