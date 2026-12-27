<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Transport;

use Valgorithms\Rigmesh\Protocol\Enum\NetworkScope;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;

/**
 * Deterministic impairment profile for offline tests and calibrated network simulations.
 * Every preset is explicitly marked Provenance::Simulated.
 */
final readonly class SimProfile
{
    public function __construct(
        public string $name,
        public float $oneWayBaseMs,
        public float $oneWayJitterMs,
        public float $bandwidthMbps,
        public float $stallProbability = 0.0,
        public float $stallMs = 0.0,
        public float $dropProbability = 0.0,
        public string $kind = 'simulated',
        public ?string $bandGhz = null,
        public ?string $phyStandard = null,
        public ?int $signalPercent = null,
    ) {
    }

    public function toLinkInfo(OsEnvironment $osEnv = OsEnvironment::Unknown): LinkInfo
    {
        return new LinkInfo(
            kind: $this->kind,
            linkSpeedMbps: $this->bandwidthMbps,
            bandGhz: $this->bandGhz,
            phyStandard: $this->phyStandard,
            signalPercent: $this->signalPercent,
            provenance: Provenance::Simulated,
            osEnv: $osEnv,
            label: $this->name,
            networkScope: $this->kind === 'bluetooth' ? NetworkScope::Bluetooth : NetworkScope::Lan,
        );
    }

    /**
     * Named calibrated presets covering wired, Wi-Fi 2.4/5/6 GHz & Wi-Fi 7 (802.11be), and Bluetooth PAN.
     *
     * @return array<string, self>
     */
    public static function presets(): array
    {
        return [
            'cable' => new self('cable', 0.3, 0.1, 2500.0, 0.0, 0.0, 0.0, 'wired'),
            'wifi_7_6ghz_strong' => new self('wifi_7_6ghz_strong', 1.1, 0.3, 2800.0, 0.001, 25.0, 0.0, 'wifi', '6', '802.11be', 95),
            'wifi_6e_6ghz_strong' => new self('wifi_6e_6ghz_strong', 1.7, 0.4, 2402.0, 0.001, 40.0, 0.0, 'wifi', '6', '802.11ax', 92),
            'wifi_6ghz_weak' => new self('wifi_6ghz_weak', 6.5, 4.5, 420.0, 0.03, 90.0, 0.01, 'wifi', '6', '802.11ax', 38),
            'wifi_5ghz_strong' => new self('wifi_5ghz_strong', 3.9, 1.2, 1201.0, 0.005, 50.0, 0.0, 'wifi', '5', '802.11ax', 85),
            'wifi_5ghz_weak' => new self('wifi_5ghz_weak', 12.0, 8.0, 180.0, 0.05, 110.0, 0.02, 'wifi', '5', '802.11ac', 32),
            'wifi_24ghz_strong' => new self('wifi_24ghz_strong', 9.0, 5.0, 144.0, 0.02, 80.0, 0.005, 'wifi', '2.4', '802.11n', 80),
            'wifi_24ghz_weak' => new self('wifi_24ghz_weak', 28.0, 18.0, 28.0, 0.10, 180.0, 0.05, 'wifi', '2.4', '802.11n', 24),
            'bluetooth_pan' => new self('bluetooth_pan', 24.0, 10.0, 2.1, 0.04, 120.0, 0.02, 'bluetooth', null, 'BT-PAN', 75),
            'bluetooth_rfcomm' => new self('bluetooth_rfcomm', 28.0, 12.0, 1.5, 0.05, 140.0, 0.02, 'bluetooth', null, 'BT-RFCOMM', 70),
        ];
    }
}
