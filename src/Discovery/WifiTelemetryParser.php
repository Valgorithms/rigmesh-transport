<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Transport\Discovery;

use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Transport\LinkInfo;

/**
 * Pure parsers for Windows netsh and Linux iw Wi-Fi telemetry.
 * Extracts band (2.4 / 5 / 6 GHz incl. upper 6 GHz up to 7125 MHz), PHY standard (802.11n/ac/ax/be),
 * channel width, link speed, and signal/RSSI — while ALWAYS stripping SSIDs, BSSIDs, and MAC addresses.
 */
final class WifiTelemetryParser
{
    public static function parseWindowsNetshInterface(string $output): ?LinkInfo
    {
        if (preg_match('/^\s*State\s*:\s*connected\b/mi', $output) !== 1) {
            return null;
        }

        $phy = self::extractLineValue($output, 'Radio type');
        $channelRaw = self::extractLineValue($output, 'Channel');
        $bandRaw = self::extractLineValue($output, 'Band');
        $rxRaw = self::extractLineValue($output, 'Receive rate \(Mbps\)');
        $txRaw = self::extractLineValue($output, 'Transmit rate \(Mbps\)');
        $signalRaw = self::extractLineValue($output, 'Signal');

        $bandGhz = null;
        if ($bandRaw !== null) {
            if (preg_match('/(2\.4|5|6)\s*GHz/i', $bandRaw, $m) === 1) {
                $bandGhz = $m[1];
            }
        }

        $freqMhz = null;
        if ($channelRaw !== null && ctype_digit(trim($channelRaw))) {
            $freqMhz = self::channelToFrequencyMhz((int) trim($channelRaw), $bandGhz);
            if ($bandGhz === null && $freqMhz !== null) {
                $bandGhz = self::frequencyToBand($freqMhz);
            }
        }

        $speedMbps = null;
        if ($rxRaw !== null && is_numeric($rxRaw)) {
            $speedMbps = (float) $rxRaw;
            if ($txRaw !== null && is_numeric($txRaw)) {
                $speedMbps = min($speedMbps, (float) $txRaw);
            }
        }

        $signalPct = null;
        if ($signalRaw !== null && preg_match('/(\d{1,3})\s*%/', $signalRaw, $m) === 1) {
            $signalPct = min(100, max(0, (int) $m[1]));
        }

        return new LinkInfo(
            kind: 'wifi',
            linkSpeedMbps: $speedMbps,
            bandGhz: $bandGhz,
            frequencyMhz: $freqMhz,
            phyStandard: $phy !== null ? self::normalizePhy($phy) : null,
            signalPercent: $signalPct,
            provenance: Provenance::Measured,
            osEnv: OsEnvironment::Windows,
            label: $bandGhz !== null ? "wifi-{$bandGhz}ghz" : 'wifi',
        );
    }

    /**
     * Parses `netsh wlan show drivers` output to report supported radio standards and bands (privacy-safe).
     *
     * @return array{radio_types: list<string>, bands_ghz: list<string>, wifi7_capable: bool}
     */
    public static function parseWindowsNetshDriverCapabilities(string $output): array
    {
        $radios = [];
        $radioLine = self::extractLineValue($output, 'Radio types supported');
        if ($radioLine !== null && preg_match_all('/802\.11[a-z]{1,2}/i', $radioLine, $m) > 0) {
            $radios = array_values(array_unique(array_map('strtolower', $m[0])));
        }

        $bands = [];
        if (preg_match_all('/\b(2\.4|5|6)\s*GHz\b/i', $output, $m) > 0) {
            $bands = array_values(array_unique($m[1]));
        }

        return [
            'radio_types' => $radios,
            'bands_ghz' => $bands,
            'wifi7_capable' => in_array('802.11be', $radios, true),
        ];
    }

    public static function parseLinuxIwLink(string $output, OsEnvironment $osEnv = OsEnvironment::LinuxNative): ?LinkInfo
    {
        if (stripos($output, 'Not connected') !== false || !str_contains($output, 'Connected to')) {
            return null;
        }

        $freqMhz = null;
        if (preg_match('/^\s*freq:\s*(\d+)/mi', $output, $m) === 1) {
            $freqMhz = (int) $m[1];
        }

        $rssiDbm = null;
        if (preg_match('/^\s*signal:\s*(-?\d+)\s*dBm/mi', $output, $m) === 1) {
            $rssiDbm = (int) $m[1];
        }

        $speedMbps = null;
        if (preg_match('/^\s*tx bitrate:\s*([0-9]+(?:\.[0-9]+)?)\s*MBit\/s/mi', $output, $m) === 1) {
            $speedMbps = (float) $m[1];
        }

        $phy = null;
        if (preg_match('/\b(EHT|HE|VHT|HT)\b/', $output, $m) === 1) {
            $phy = match ($m[1]) {
                'EHT' => '802.11be',
                'HE' => '802.11ax',
                'VHT' => '802.11ac',
                'HT' => '802.11n',
            };
        }

        $widthMhz = null;
        if (preg_match('/\b(20|40|80|160|320)MHz\b/i', $output, $m) === 1) {
            $widthMhz = (int) $m[1];
        }

        $bandGhz = $freqMhz !== null ? self::frequencyToBand($freqMhz) : null;

        return new LinkInfo(
            kind: 'wifi',
            linkSpeedMbps: $speedMbps,
            bandGhz: $bandGhz,
            frequencyMhz: $freqMhz,
            phyStandard: $phy,
            channelWidthMhz: $widthMhz,
            rssiDbm: $rssiDbm,
            provenance: Provenance::Measured,
            osEnv: $osEnv,
            label: $bandGhz !== null ? "wifi-{$bandGhz}ghz" : 'wifi',
        );
    }

    public static function frequencyToBand(int $freqMhz): ?string
    {
        if ($freqMhz >= 2400 && $freqMhz <= 2500) {
            return '2.4';
        }
        if ($freqMhz >= 5150 && $freqMhz <= 5925) {
            return '5';
        }
        if ($freqMhz >= 5925 && $freqMhz <= 7125) {
            return '6';
        }

        return null;
    }

    private static function channelToFrequencyMhz(int $channel, ?string $bandGhz): ?int
    {
        if ($bandGhz === '6' && $channel >= 1 && $channel <= 233) {
            return 5950 + ($channel * 5);
        }
        if ($channel >= 1 && $channel <= 13 && ($bandGhz === null || $bandGhz === '2.4')) {
            return 2407 + ($channel * 5);
        }
        if ($channel === 14 && ($bandGhz === null || $bandGhz === '2.4')) {
            return 2484;
        }
        if ($channel >= 36 && $channel <= 177 && ($bandGhz === null || $bandGhz === '5')) {
            return 5000 + ($channel * 5);
        }

        return null;
    }

    private static function normalizePhy(string $phy): string
    {
        $clean = trim($phy);
        if (preg_match('/(802\.11[a-z]{1,2})/i', $clean, $m) === 1) {
            return strtolower($m[1]);
        }

        return $clean;
    }

    private static function extractLineValue(string $output, string $labelPattern): ?string
    {
        if (preg_match('/^\s*' . $labelPattern . '\s*:\s*(.+)$/mi', $output, $m) === 1) {
            return trim($m[1]);
        }

        return null;
    }
}
