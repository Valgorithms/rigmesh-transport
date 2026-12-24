<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Transport;

use Valgorithms\Rigmesh\Protocol\Enum\NetworkScope;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Protocol\Privacy\PrivacySanitizer;

/**
 * Sanitized link metadata without SSID, BSSID, MAC, IP, or hostname fields.
 */
final readonly class LinkInfo
{
    public function __construct(
        public string $kind,
        public ?float $linkSpeedMbps = null,
        public ?string $bandGhz = null,
        public ?int $frequencyMhz = null,
        public ?string $phyStandard = null,
        public ?int $channelWidthMhz = null,
        public ?int $signalPercent = null,
        public ?int $rssiDbm = null,
        public Provenance $provenance = Provenance::Measured,
        public OsEnvironment $osEnv = OsEnvironment::Unknown,
        public ?string $label = null,
        public NetworkScope $networkScope = NetworkScope::Lan,
    ) {
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        /** @var array<string, mixed> */
        return PrivacySanitizer::sanitizeArray([
            'kind' => $this->kind,
            'label' => $this->label,
            'link_speed_mbps' => $this->linkSpeedMbps,
            'band_ghz' => $this->bandGhz,
            'frequency_mhz' => $this->frequencyMhz,
            'phy_standard' => $this->phyStandard,
            'channel_width_mhz' => $this->channelWidthMhz,
            'signal_percent' => $this->signalPercent,
            'rssi_dbm' => $this->rssiDbm,
            'provenance' => $this->provenance->value,
            'os_env' => $this->osEnv->value,
            'network_scope' => $this->networkScope->value,
        ]);
    }
}
