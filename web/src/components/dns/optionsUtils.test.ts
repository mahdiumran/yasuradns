import { expect, it } from "vitest";
import { smartDNSZones } from "./optionsUtils";

it("lists SmartDNS zones only while it serves selected domains", () => {
  const on = { smartdns_enabled: "yes", smartdns_mode: "domains", smartdns_domains: "TikTok.com\nexample.id, tiktok.com.\n" };
  expect(smartDNSZones(on)).toEqual(["example.id.", "tiktok.com."]);
  expect(smartDNSZones({ ...on, smartdns_enabled: "no" })).toEqual([]);
  expect(smartDNSZones({ ...on, smartdns_mode: "all" })).toEqual([]);
  expect(smartDNSZones(undefined)).toEqual([]);
});
