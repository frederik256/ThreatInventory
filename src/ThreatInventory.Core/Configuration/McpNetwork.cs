using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace ThreatInventory.Core.Configuration;

public static class McpNetwork
{
    private static readonly IPNetwork Overlay = IPNetwork.Parse("100.64.0.0/10");

    public static bool IsOverlayAddress(IPAddress? address) =>
        address is { AddressFamily: AddressFamily.InterNetwork } && Overlay.Contains(address);

    public static bool IsLocalOverlayAddress(IPAddress? address)
    {
        if (!IsOverlayAddress(address))
            return false;

        try
        {
            return NetworkInterface.GetAllNetworkInterfaces().Any(network =>
                network.GetIPProperties().UnicastAddresses.Any(unicast => unicast.Address.Equals(address)));
        }
        catch (NetworkInformationException)
        {
            return false;
        }
    }
}
