(* mirage >= 4.9.0 & < 4.11.0 *)

open Mirage

let main =
  main
    ~packages:
      [
        package "mirage-net-xen" ~min:"2.1.4";
        package "mirage-qubes" ~min:"0.9.1";
        package "mirage-nat" ~min:"3.0.1";
        package "mirage-logs";
        package "mirage-xen" ~min:"8.0.0";
      ]
    "Unikernel.Main" job

let () = register "qubes-nat" [ main ]
