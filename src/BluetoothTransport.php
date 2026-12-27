<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Transport;

use React\Promise\PromiseInterface;
use RuntimeException;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkScope;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;
use Valgorithms\Rigmesh\Protocol\Privacy\PrivacySanitizer;

use function React\Promise\reject;

/**
 * Pluggable Bluetooth PAN / RFCOMM transport wrapper with explicit OS capability reporting,
 * canonical Rigmesh RFCOMM SPP UUID, and public-safe Bluetooth adapter discovery parsers.
 * For example, WSL2 typically lacks /sys/class/bluetooth and reports unavailable cleanly.
 */
final class BluetoothTransport implements TransportInterface
{
    /**
     * Canonical Rigmesh Bluetooth RFCOMM Serial Port Profile (SPP) service UUID.
     * Shared identically across Windows/Linux `rigmesh_bt_bridge` and Android `BluetoothRfcommTransport`.
     */
    public const string RIGMESH_SPP_UUID = '7a4b9c10-5e2d-4c8a-9b3f-1d6e8f0a2c41';

    public const string PROFILE_PAN = 'BT-PAN';
    public const string PROFILE_RFCOMM = 'BT-RFCOMM';
    public const int MIN_RFCOMM_CHANNEL = 1;
    public const int MAX_RFCOMM_CHANNEL = 30;

    /** @var (callable(Frame): (Frame|PromiseInterface<Frame>))|null */
    private $channel;

    /**
     * @param (callable(Frame): (Frame|PromiseInterface<Frame>))|null $channel
     */
    public function __construct(
        ?callable $channel = null,
        private readonly bool $available = false,
        private readonly string $profileLabel = self::PROFILE_PAN,
        private readonly float $linkSpeedMbps = 2.1,
        private readonly OsEnvironment $osEnv = OsEnvironment::Unknown,
        private readonly Provenance $provenance = Provenance::Untested,
    ) {
        $this->channel = $channel;
    }

    public static function isSupportedOnHost(OsEnvironment $osEnv, ?bool $sysfsBluetoothExists = null): bool
    {
        if ($osEnv === OsEnvironment::Wsl2) {
            return $sysfsBluetoothExists ?? is_dir('/sys/class/bluetooth');
        }
        if ($osEnv === OsEnvironment::LinuxNative) {
            return $sysfsBluetoothExists ?? is_dir('/sys/class/bluetooth');
        }

        return $osEnv === OsEnvironment::Windows
            || $osEnv === OsEnvironment::MacOs
            || $osEnv === OsEnvironment::Android;
    }

    /**
     * Validate and normalize a 48-bit Bluetooth device address (BD_ADDR) to uppercase colon form.
     * Returns null for invalid inputs. Callers MUST NOT log raw BD_ADDRs in public artifacts.
     */
    public static function normalizeMac(string $raw): ?string
    {
        $trimmed = trim($raw);
        if (!preg_match('/^(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$/', $trimmed)) {
            return null;
        }

        return strtoupper(str_replace('-', ':', $trimmed));
    }

    public static function redactMac(string $raw): string
    {
        if (self::normalizeMac($raw) !== null) {
            return '[REDACTED_MAC]';
        }

        return PrivacySanitizer::sanitizeString($raw);
    }

    public static function isValidRfcommChannel(int $channel): bool
    {
        return $channel >= self::MIN_RFCOMM_CHANNEL && $channel <= self::MAX_RFCOMM_CHANNEL;
    }

    public static function isValidUuid(string $uuid): bool
    {
        return preg_match(
            '/^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/',
            trim($uuid),
        ) === 1;
    }

    /**
     * Parse sanitized Windows `Get-NetAdapter` Bluetooth PAN table/line output without retaining
     * raw adapter MACs or IP addresses.
     *
     * @return array{bluetooth_pan_up: bool, link_speed_mbps: ?float, adapter_count: int}
     */
    public static function parseWindowsAdapterSummary(string $output): array
    {
        $panUp = false;
        $speedMbps = null;
        $adapterCount = 0;

        foreach (preg_split('/\r?\n/', $output) ?: [] as $line) {
            $trimmed = trim($line);
            if ($trimmed === '' || stripos($trimmed, 'bluetooth') === false) {
                continue;
            }
            $adapterCount++;
            if (preg_match('/\bUp\b/i', $trimmed) === 1) {
                $panUp = true;
            }
            if (preg_match('/(\d+(?:\.\d+)?)\s*(Mbps|Kbps|Gbps)\b/i', $trimmed, $m) === 1) {
                $val = (float) $m[1];
                $unit = strtolower($m[2]);
                $mbps = match ($unit) {
                    'kbps' => $val / 1000.0,
                    'gbps' => $val * 1000.0,
                    default => $val,
                };
                if ($speedMbps === null || $mbps > $speedMbps) {
                    $speedMbps = $mbps;
                }
            }
        }

        return [
            'bluetooth_pan_up' => $panUp,
            'link_speed_mbps' => $speedMbps,
            'adapter_count' => $adapterCount,
        ];
    }

    /**
     * Summarize Linux `/sys/class/bluetooth` (`hci*`) and `/sys/class/net` (`bnep*`) entries safely.
     *
     * @param list<string> $bluetoothEntries
     * @param list<string> $netInterfaces
     * @return array{controller_count: int, pan_interfaces: list<string>, rfcomm_capable: bool}
     */
    public static function parseLinuxBluetoothSysfs(array $bluetoothEntries, array $netInterfaces = []): array
    {
        $controllers = 0;
        foreach ($bluetoothEntries as $entry) {
            if (preg_match('/^hci\d+$/', trim($entry)) === 1) {
                $controllers++;
            }
        }

        $panIfaces = [];
        foreach ($netInterfaces as $iface) {
            $clean = trim($iface);
            if (preg_match('/^bnep\d+$/', $clean) === 1) {
                $panIfaces[] = $clean;
            }
        }

        return [
            'controller_count' => $controllers,
            'pan_interfaces' => $panIfaces,
            'rfcomm_capable' => $controllers > 0,
        ];
    }

    public function isAvailable(): bool
    {
        return $this->available && $this->channel !== null;
    }

    public function name(): string
    {
        return 'bluetooth';
    }

    public function linkInfo(): LinkInfo
    {
        return new LinkInfo(
            kind: 'bluetooth',
            linkSpeedMbps: $this->available ? $this->linkSpeedMbps : null,
            phyStandard: PrivacySanitizer::sanitizeString($this->profileLabel),
            provenance: $this->available ? $this->provenance : Provenance::Untested,
            osEnv: $this->osEnv,
            label: $this->available ? 'bluetooth-available' : 'bluetooth-unavailable',
            networkScope: NetworkScope::Bluetooth,
        );
    }

    public function sendFrame(Frame $frame): PromiseInterface
    {
        if (!$this->isAvailable() || $this->channel === null) {
            return reject(new RuntimeException('Bluetooth transport is not available on this host.'));
        }

        return FrameExchange::invoke($this->channel, $frame);
    }

    public function close(): void
    {
        $this->channel = null;
    }
}
