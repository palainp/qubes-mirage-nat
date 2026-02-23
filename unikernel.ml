open Lwt
open Qubes

let ( let* ) = Lwt.bind
let ( % ) f g = fun x -> f (g x)
module Vif = Vif.Make (Xenstore.Make (Xen_os.Xs))

module UplinkEth = Ethernet.Make (Vif)
module Arp = Arp.Make (UplinkEth)
module I = Static_ipv4.Make (UplinkEth) (Arp)

module My_vif = My_vif.Make (Vif)
module Clients = Clients.Make(My_vif)

let src = Logs.Src.create "unikernel" ~doc:"Main unikernel code"

module Log = (val Logs.src_log src : Logs.LOG)

module Main = struct

  (* ------------------- *)
  (* Helpers *)
  let or_raise msg pp = function
    | Ok x -> x
    | Error e -> failwith (Fmt.str "%s: %a" msg pp e)

  type uplink = {
    mutable fragments : Fragments.Cache.t;
    net : Vif.t;
    eth : UplinkEth.t;
    arp : Arp.t;
    ip : Ipaddr.V4.t;
    netvm_mac : Macaddr.t;
  }

  type t = {
    table : Mirage_nat_lru.t;
    uplink : uplink;
        (* dns0 and dns1 from qubesDB, and the resolver address from command line *)
    dns : Ipaddr.V4.t * Ipaddr.V4.t;
    clients : Clients.t;
  }


  (* ------------------- *)
  (* comment PA: Proposition to add in mirage-qubes *)

  (* Create a vif dedicated for a new client, pass packet to the fhandler function when they arrive *)
  let add_vif t ~finalisers ({ Dao.Client_vif.domid; device_id } as client_vif) ipaddr fhandler () =
    Log.info (fun m -> m "ADD_VIF STEP 1: will add a new client interface");
    let open Lwt.Infix in
    let* backend = Vif.make_backend ~domid ~device_id in
    Log.info (fun m -> m "ADD_VIF STEP 2: backend created");
    let gateway = Clients.default_gateway t.clients in
    Log.info (fun m -> m "ADD_VIF STEP 2b: got gateway");
    let* vif = My_vif.make backend client_vif ~gateway ipaddr in
    Log.info (fun m -> m "ADD_VIF STEP 3: vif created");
    let* () = Clients.add_client t.clients vif in
    Log.info (fun m -> m "ADD_VIF STEP 4: client added");
    Finaliser.add
      ~finaliser:(fun () -> Clients.rem_client t.clients vif)
      finalisers;
    let fragment_cache = ref (Fragments.Cache.empty (256 * 1024)) in

    let listener =
      let fn () =
        Log.info (fun m -> m "ADD_VIF STEP 5: fn started");
        let arpv4 = My_vif.Client_arp.input vif.My_vif.arp in
        let ipv4 packet =
          let cache', r =
            Nat_packet.of_ipv4_packet !fragment_cache
              ~now:(Mirage_mtime.elapsed_ns ())
              packet
          in
          fragment_cache := cache';
          match r with
          | Error e ->
              Log.warn (fun f ->
                  f "Ignored unknown IPv4 message: %a" Nat_packet.pp_error e);
              Lwt.return_unit
          | Ok None -> Lwt.return_unit
          | Ok (Some packet) -> fhandler t packet
        in
        let header_size = Ethernet.Packet.sizeof_ethernet
        and input frame =
          match Ethernet.Packet.of_cstruct frame with
          | Error err ->
              Log.warn (fun f -> f "Invalid Ethernet frame: %s" err);
              Lwt.return_unit
          | Ok (eth, payload) -> (
              match eth.Ethernet.Packet.ethertype with
              | `ARP -> arpv4 payload
              | `IPv4 -> ipv4 payload
              | `IPv6 -> Lwt.return_unit)
        in
        Log.info (fun m -> 
          m "About to call listen on backend for domid=%d evtchn=%d" 
          domid 
          (Xen_os.Eventchn.to_int backend.t.evtchn));
        Log.debug (fun m -> m "%a starts to listen packets" My_vif.pp vif);
        Vif.listen backend ~header_size input >>= function
        | Error err ->
            Logs.err (fun m ->
                m "Private interface %a stopped: %a" Vif.pp_error err
                  My_vif.pp vif);
            Lwt.return_unit
        | Ok () ->
            Log.debug (fun m ->
                m "Private interface %a terminated normally" My_vif.pp vif);
            Lwt.return_unit
      in
      Lwt.catch fn @@ function
      | Lwt.Canceled -> Lwt.return_unit
      | exn -> Lwt.fail exn
    in
    Finaliser.add ~finaliser:(fun () -> Lwt.cancel listener) finalisers;
    Log.info (fun m -> m "About to launch listener in async for domid=%d" domid);
    Lwt.async (fun () -> listener);
    Log.info (fun m -> m "Listener launched for domid=%d" domid);
    Lwt.return finalisers

  (* Handles the connexion with a new client *)
  let add_client t client_vif ipaddr fhandler =
    let finalisers = Finaliser.create () in
    Lwt.catch (add_vif t ~finalisers client_vif ipaddr fhandler) @@ function
    | exn ->
        Logs.warn (fun f ->
            f "Error with client %a: %s" Dao.Client_vif.pp client_vif
              (Printexc.to_string exn));
        Lwt.return finalisers

  (* Waits for new clients *)
  let wait_clients t fhandler =
    let clients : Finaliser.t Dao.Vif_map.t ref = ref Dao.Vif_map.empty in
    Dao.watch_clients @@ fun m ->
    Logs.debug (fun m -> m "The network topology was updated");
    let clean_up_clients client_vif finalisers =
      if not (Dao.Vif_map.mem client_vif m) then (
        clients := Dao.Vif_map.remove client_vif !clients;
        Logs.info (fun f -> f "client %a has gone" Dao.Client_vif.pp client_vif);
        Finaliser.finalise finalisers)
    in
    let rec add_new_clients seq =
      match Seq.uncons seq with
      | Some ((client_vif, ipaddr), seq)
        when not (Dao.Vif_map.mem client_vif !clients) ->
          let* finalisers = add_client t client_vif ipaddr fhandler in
          Logs.debug (fun f ->
              f "client %a arrived" Dao.Client_vif.pp client_vif);
          clients := Dao.Vif_map.add client_vif finalisers !clients;
          add_new_clients seq
      | Some (_, seq) -> add_new_clients seq
      | None -> Lwt.return_unit
    in
    Logs.debug (fun m -> m "Clean-up clients");
    Dao.Vif_map.iter clean_up_clients !clients;
    let open Lwt.Infix in
    Logs.debug (fun m -> m "Add new clients");
    add_new_clients (Dao.Vif_map.to_seq m) >|= fun () ->
    Logs.debug (fun m -> m "The unikernel is in-sync with the network topology")


  (* ------------------- *)
  (* Actual NAT code *)
  (* Write a Nat_packet to the uplink interface *)
  let to_upstream t packet =
    Log.debug(fun f -> f "I will send a packet to netvm");
    Lwt.catch
      (fun () ->
        let uplink = t.uplink.eth in
        let fragments = ref [] in
        (* let `IPv4 (_, l4) = packet in
        let payload = match l4  with
         | `TCP (_, payload) -> payload
         | `UDP (_, payload) -> payload
         | `ICMP (_, payload) -> payload
        in*)
        (* let mac = UplinkEth.mac uplink in *)
        (* let size = Cstruct.length payload in *)
        (* Log.warn(fun f -> f "Send to upstream: %dB from %a to %a" size Macaddr.pp mac Macaddr.pp t.uplink.netvm_mac); *)
        ( UplinkEth.write uplink t.uplink.netvm_mac `IPv4 (fun b ->
              match Nat_packet.into_cstruct packet b with
              | Error e ->
                  Log.warn (fun f ->
                      f "Failed to write packet to upstream: %a" Nat_packet.pp_error e);
                  0
              | Ok (n, frags) ->
                  (* Cstruct.hexdump b ; *)
                  fragments := frags;
                  n)
        >|= function
          | Ok () -> ()
          | Error _e -> Log.err (fun f -> f "error trying to send to upstream")
        )
        >>= fun () ->
        Lwt_list.iter_s
          (fun f ->
            let size = Cstruct.length f in
            (* Log.warn(fun f -> f "with fragments:"); *)
            (* Cstruct.hexdump f ; *)
            UplinkEth.write uplink (UplinkEth.mac uplink) `IPv4 (fun b ->
                Cstruct.blit f 0 b 0 size;
                size)
            >|= function
            | Ok () -> ()
            | Error _e ->
                Log.err (fun f -> f "error trying to send to upstream"))
          !fragments)
      (fun ex ->
        Log.err (fun f ->
            f "uncaught exception trying to send to uplink: %s"
              (Printexc.to_string ex));
        Lwt.return_unit)

  (* Write a Nat_packet to the vif interface *)
  let to_client vif packet =
    Log.debug(fun f -> f "I will send a packet to a client");
    Lwt.catch
      (fun () ->
        let fragments = ref [] in
        (*let `IPv4 (_, l4) = packet in
        let payload = match l4  with
         | `TCP (_, payload) -> payload
         | `UDP (_, payload) -> payload
         | `ICMP (_, payload) -> payload
        in*)
        (* Log.warn(fun f -> f "Packet size requested to client: %d" (Cstruct.length payload)); *)
        ( My_vif.Client_ethernet.write vif.My_vif.ethernet (snd vif.My_vif.mac) `IPv4
            (fun b ->
              match Nat_packet.into_cstruct packet b with
              | Error e ->
                  Log.warn (fun f ->
                      f "Failed to write packet to client: %a" Nat_packet.pp_error e);
                  0
              | Ok (n, frags) ->
                  fragments := frags;
                  n)
        >|= function
          | Ok () -> ()
          | Error _e -> Log.err (fun f -> f "error trying to send to client") )
        >>= fun () ->
        Lwt_list.iter_s
          (fun f ->
            let size = Cstruct.length f in
            My_vif.Client_ethernet.write vif.My_vif.ethernet (snd vif.mac) `IPv4
              (fun b ->
                Cstruct.blit f 0 b 0 size;
                size)
            >|= function
            | Ok () -> ()
            | Error _e -> Log.err (fun f -> f "error trying to send to client"))
          !fragments)
      (fun ex ->
        (* Usually Netback_shutdown, because the client disconnected *)
        Log.err (fun f ->
            f "uncaught exception trying to send to client: %s"
              (Printexc.to_string ex));
        Lwt.return_unit)

  (* Translate the packet according to the NAT table *)
  let translate t packet =
    match Mirage_nat_lru.translate t.table packet with
    | Ok packet -> Some packet
    | Error `Untranslated ->
        Log.debug (fun f -> f "Failed to NAT %a" Nat_packet.pp packet);
        None
    | Error `TTL_exceeded ->
        (* TODO(dinosaure): should report ICMP error message to src. *)
        Logs.warn (fun m -> m "TTL exceeded");
        None

  (* Add the packet to the NAT table, and forward uplink it afterward *)
  let nat_and_forward t packet =
    match
      Mirage_nat_lru.add t.table packet t.uplink.ip
        (fun () -> Some (Randomconv.int16 Mirage_crypto_rng.generate))
        `NAT
    with
    | Error err ->
        Logs.warn (fun m ->
            m "Failed to add a NAT rule: %a" Mirage_nat.pp_error err);
        Lwt.return_unit
    | Ok () -> (
        (* In all other cases, forward to uplink *)
        match translate t packet with
        | Some packet -> to_upstream t packet
        | None -> Lwt.return_unit)

  (* clients packets to upstream *)
  let handle_private t packet =
    Log.debug(fun f -> f "I wgot a packet from a client");
    let _ = Qubes.Misc.check_memory ~fraction:20 () in
    (* TODO: do something when Memory_critical is returned *)
    match Mirage_nat_lru.translate t.table packet with
    | Ok packet -> to_upstream t packet
    | Error `TTL_exceeded ->
        Logs.warn (fun m -> m "TTL exceeded");
        Lwt.return_unit
    | Error `Untranslated ->
        (* A new flow packet *)
         nat_and_forward t packet

  (* uplink packets uplink to the destination client *)
  let handle_uplink t packet =
    Log.debug(fun f -> f "I got a packet from netvm");
    let _ = Qubes.Misc.check_memory ~fraction:20 () in
    match translate t packet with
    | Some frame -> (
        let (`IPv4 (hdr, _payload)) = frame in
        let dest = hdr.Ipv4_packet.dst in
        match Clients.lookup t.clients dest with
        | Some vif ->
            Logs.debug (fun m -> m "Sending a packet to %a" Ipaddr.V4.pp dest);
            to_client vif frame
        | None ->
            Logs.warn (fun m ->
                m "%a does not exist as a client" Ipaddr.V4.pp dest);
            Lwt.return_unit)
    | None ->
        Logs.debug (fun m -> m "Not translated");
        Lwt.return_unit

  (* wait for uplink packets and put them into [t.oc] *)
  let uplink_loop t =
    Vif.listen t.uplink.net ~header_size:Ethernet.Packet.sizeof_ethernet
      (fun frame ->
        Log.debug(fun f -> f "got a frame in uplink_loop");
        let now = Mirage_mtime.elapsed_ns () in
        (* Handle one Ethernet frame from NetVM *)
        UplinkEth.input t.uplink.eth ~arpv4:(Arp.input t.uplink.arp)
          ~ipv4:(fun ip ->
            let fragments, r =
              Nat_packet.of_ipv4_packet t.uplink.fragments ~now ip
            in
            t.uplink.fragments <- fragments;
            match r with
            | Error e ->
                Log.warn (fun f ->
                    f "Ignored unknown IPv4 message from uplink: %a"
                      Nat_packet.pp_error e);
                Lwt.return_unit
            | Ok None -> Lwt.return_unit
            | Ok (Some packet) -> handle_uplink t packet)
          ~ipv6:(fun _ip -> Lwt.return_unit)
          frame)
    >|= or_raise "Uplink listen loop" Vif.pp_error


  (* Main unikernel entry point (called from auto-generated main.ml). *)
  let start () =
    let open Lwt.Syntax in
    let start_time = Mirage_mtime.elapsed_ns () in
    (* Start qrexec agent and QubesDB agent in parallel *)
    let* qrexec = RExec.connect ~domid:0 () in
    let* qubesDB = DB.connect ~domid:0 () in

    let startup_time =
      let ( - ) = Int64.sub in
      let time_in_ns = Mirage_mtime.elapsed_ns () - start_time in
      Int64.to_float time_in_ns /. 1e9
    in
    Log.info (fun f ->
        f "QubesDB and qrexec agents connected in %.3f s" startup_time);

    (* Set up networking *)

    (* comment PA: add command line parameters for the table size *)
    let nat =
      Mirage_nat_lru.empty ~tcp_size:1024 ~udp_size:1024 ~icmp_size:20
    in

    Dao.read_network_config qubesDB >>= fun cfg ->
    Dao.print_network_config cfg ;
    let my_ip = cfg.Dao.ip in
    let gateway_ip = cfg.Dao.gateway in

    Vif.connect "0" >>= fun net ->
    UplinkEth.connect net >>= fun eth ->
    Arp.connect eth >>= fun arp ->
    Arp.add_ip arp my_ip >>= fun () ->
    let cidr = Ipaddr.V4.Prefix.make 0 my_ip in
    I.connect ~cidr ~gateway:gateway_ip eth arp >>= fun _ip ->

(*
    let* netvm_mac =
      Arp.query arp gateway_ip >>= function
      | Error e ->
          Log.err (fun f -> f "Getting MAC of our NetVM: %a" Arp.pp_error e);
          (* This mac address is a special address used by Qubes when the device
               is not managed by Qubes itself. This can occurs inside a service
               AppVM (e.g. VPN) when the service creates a new interface. *)
          Lwt.return (Macaddr.of_string_exn "fe:ff:ff:ff:ff:ff")
      | Ok mac -> Lwt.return mac
    in
*)
    let netvm_mac = Macaddr.of_string_exn "fe:ff:ff:ff:ff:ff" in
    let clients = Clients.create cfg in

    let fragments_cache = Fragments.Cache.empty (256 * 1024) in
    let t =
      {
        table = nat;
        uplink = { fragments = fragments_cache; net; eth; arp; ip = my_ip ; netvm_mac };
        dns = (fst cfg.Dao.dns, snd cfg.Dao.dns);
        clients;
      }
    in

    Log.debug(fun f -> f "startup done, will wait packets now");
    (* Run until something fails or we get a shutdown request. *)
    let* () =
      Lwt.pick
        [
          RExec.listen qrexec ();
          Qubes.Misc.shutdown;
          uplink_loop t;
          wait_clients t handle_private;
        ]
    in

    (* Give the console daemon time to show any final log messages. *)
    Mirage_sleep.ns (1.0 *. 1e9 |> Int64.of_float)
end
