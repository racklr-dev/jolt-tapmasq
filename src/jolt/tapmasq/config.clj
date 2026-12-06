;; jolt.tapmasq.config — the PURE half of the egress domain-gating: the dnsmasq
;; config generation and the allow-list set computation. No shell, no IO, so
;; writ can spec it; jolt.tapmasq (the impure shell seam) re-exports these.
(ns jolt.tapmasq.config
  (:require [clojure.string :as str]))

(defn dnsmasq-config
  "The dhcpd.conf we own: DHCP on the TAP, default route to the host TAP IP,
  and DNS pointed at the allow-list resolver. opts: :interface :subnet-cidr
  (host side) :range-start :range-end :dns, and optionally :upstream (a resolver
  dnsmasq forwards queries to; omit to stay DHCP-only), :allow-domains (domain
  allow-list — when present, dnsmasq forwards only those domains and their
  subdomains upstream and sinkholes everything else, so DNS itself becomes the
  domain gate)."
  [{:keys [interface subnet-cidr range-start range-end dns upstream allow-domains]}]
  (let [host-ip (first (str/split subnet-cidr #"/"))]
    (str "interface=" interface "\n"
         "bind-interfaces\n"
         "except-interface=lo\n"
         "dhcp-range=" range-start "," range-end ",255.255.255.0,12h\n"
         "dhcp-option=3," host-ip "\n"
         "dhcp-option=6," dns "\n"
         "no-resolv\n"
         (if (seq allow-domains)
           (str (apply str (for [d allow-domains]
                             (str "server=/" d "/" upstream "\n")))
                "address=/#/0.0.0.0\n")
           (when upstream (str "server=" upstream "\n"))))))

(defn allow-domain-set
  "The allow-list after adding `domain`: the prior domains plus the new one,
  deduplicated, order-preserving. The pure half of egress-allow!'s domain book."
  [domains domain]
  (vec (distinct (conj (vec domains) domain))))
