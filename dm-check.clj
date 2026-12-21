(ns dm-check (:require [jolt.tapmasq :as net]))
(print (net/dnsmasq-config {:interface "jolt1" :subnet-cidr "10.44.1.1/24"
                            :range-start "10.44.1.10" :range-end "10.44.1.100"
                            :dns "10.44.1.1" :upstream "1.1.1.1"
                            :allow-domains ["example.com" "iana.org"]}))
