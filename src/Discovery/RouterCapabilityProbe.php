<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Transport\Discovery;

use Valgorithms\Rigmesh\Protocol\Privacy\PrivacySanitizer;

/**
 * Read-only UPnP SSDP capability detector for ISP rental routers (Cox/Spectrum).
 * Never creates port forwards or exposes unauthenticated ports to WAN.
 */
final class RouterCapabilityProbe
{
    public const string SSDP_MSEARCH_IGD = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";

    /**
     * @param list<string> $ssdpResponses
     * @return array{upnp_igd_available: bool, responses_seen: int, note: string}
     */
    public static function summarizeSsdpResponses(array $ssdpResponses): array
    {
        $igdFound = false;
        foreach ($ssdpResponses as $raw) {
            $sanitized = PrivacySanitizer::sanitizeString($raw);
            if (stripos($sanitized, 'InternetGatewayDevice') !== false && stripos($sanitized, '200 OK') !== false) {
                $igdFound = true;
            }
        }

        return [
            'upnp_igd_available' => $igdFound,
            'responses_seen' => count($ssdpResponses),
            'note' => $igdFound
                ? 'Router advertises read-only UPnP IGD; rigmesh still prefers LAN/outbound Discord control without opening WAN ports.'
                : 'No UPnP IGD detected; assuming restricted ISP gateway (outbound DiscordPHP + LAN pairing still work).',
        ];
    }
}
