# Client

This is a small tutorial for using the OPC UA client library. It will assume you are familiar with OPC UA,
Rust and tools such as `cargo`.

1. A small overview of OPC UA is found [here](./opc_ua_overview.md).
2. `async-opcua`'s compatibility with the standard is described [here](./compatibility.md). 

## Life Cycle

The first thing you will need is a `Client`, which serves as a container for configuration, and a high-level utility for creating sessions and doing one-off operations such as reading endpoints from OPC-UA servers.

To get a client, you should use the `ClientBuilder`, for example:

```rust
let mut client = ClientBuilder::new()
    .application_name("My First Client")
    .application_uri("urn:MyFirstClient")
    .create_sample_keypair(true)
    .trust_server_certs(false)
    .session_retry_limit(3)
    .client()?;
```

You may also load configuration from a yaml config file, see `samples/client.conf`.

Next you will need to connect to a server. There are many different ways to do this. The following is a non-exhaustive list:

 - Use one of the `connect_*` endpoints on `Client`, such as `connect_to_matching_endpoint` which attempts to find an endpoint with the given policy, URL, mode and identity token, or `connect_to_endpoint_directly` which skips listing endpoints and connects directly. You may also set endpoints in config and connect to one of those.
 - Use the session builder, `client.session_builder()` to customize the selection, including connecting to the endpoint with the highest available security.

```rust
let (session, event_loop) client.session_builder()
    .with_endpoints(client.get_server_endpoints_from_url("opc.tcp://some-server:62546").await?)
    .user_identity_token(IdentityToken::new_user_name(username, password))
    .connect_to_best_endpoint(true)
    .build(client.certificate_store().clone())?;
```

Either way, once you provide a selected endpoint, either after listing them from the server or by obtaining it in some other way, you immediately get an `Arc<Session>` and a `SessionEventLoop`. To be able to do anything you need to drive the event loop:

```rust
// Spawn the event loop on a tokio task.
event_loop.spawn();
```

The easiest way to do so is to spawn it on a task, but you may also drive it in a `select!` loop. In this case you need to be very careful to not block the event loop waiting for a response, for example the following will deadlock:

```rust
// Do not do this!
let mut evt_loop_fut = pin!(event_loop.run());
loop {
    select! {
        _ = &mut evt_loop_fut => {},
        _ = tokio::time::sleep(Duration::from_sec(1)) => {
            let val = session.read(&[id], TimestampsToReturn::Both, 0.0).await?;
        }
    }
}
```

This deadlocks until an outer timeout because when the `read` call is being executed, nothing is polling the event loop future, so nothing is sending the `Read` request or listening for a response.

In general, avoid the `select!` pattern unless you know what you're doing. The main advantage is that it allows for backpressure, since if you receive and process messages from subscriptions in the same select loop as the event loop future, you will automatically suspend the event loop if the machine is overloaded with work trying to process the last batch of messages. This backpressure flows all the way to the server, where eventually, if a server is producing more messages than the client can handle, queues start to overflow.

Once you have a client, and are polling the event loop, the session will try to connect to the server. Note that until `session.wait_for_connection()` returns `true`, the session isn't actually connected, and in fact the configuration may not be valid at all so there's no guarantee the connection will succeed. The session will keep trying until it exhausts it's attempts.

Once `wait_for_connection` returns `true`, we have an authenticated session on the server and may use the session to call services on the server.

## Example

The following is an end-to-end example of creating an OPC-UA client that can connect to the `simple-server` example.

### Create a simple project

We're going to start with a blank project. 

```
cargo init --bin test-client
```

## Import the crate

The `opcua` is the crate containing the client side API. So first edit your `Cargo.toml` to 
add that dependency. You will also need `tokio`:

```toml
[dependencies]
async-opcua = { version = "0.14", features = ["client"] }
tokio = { version = "1", features = ["full"] }
```

## Create your client

The `Client` object represents a configured client describing its identity and set of behaviours.
 
There are three ways we can create one. 

1. Via a `ClientBuilder`
2. Externally by loading a a configuration file.
3. Hybrid approach, load some defaults from a configuration file and override them from a `ClientBuilder`.

We'll use a pure `ClientBuilder` approach below because it's the simplest to understand without worrying about file paths or file formats.

A builder pattern in Rust consists of a number of configuration calls chained together that eventually yield the object we are building.

```rust
use opcua::client::prelude::*;

fn main() {
    let mut client = ClientBuilder::new()
        .application_name("My First Client")
        .application_uri("urn:MyFirstClient")
        .create_sample_keypair(true)
        .trust_server_certs(true)
        .session_retry_limit(3)
        .client().unwrap();

    //... connect to server
}
```

So here we use `ClientBuilder` to construct a `Client` that will:

* Be called "My First Client" and a uri of "urn:MyFirstClient"
* Automatically create a private key and public certificate (if none already exists)
* Automatically trust the server's cert during handshake.
* Retry up to 3 times to reconnect if the connection goes down.

### Security

Security is an important feature of OPC UA. Because the builder has called `create_sample_keypair(true)`  it will automatically create a self-signed private key and public cert if the files do not already exist. If  we did not set this line then something else would have to create the key-pair, for example an external script.

But as it is set, the first time it starts it will create a directory called `./pki` (relative to the working directory) and create a private key and public certificate files.

```
./pki/own/cert.der
./pki/private/private.pem
```

These files are X509 (`cert.der`) and private key (`private.pem`) files respectively. The X509 is a certificate containing information about the client "My First Client" and the public key.

For security purposes, clients are required to trust server certificates (and servers are  required to trust clients), but for demo purposes we've told the client to automatically trust the server by calling `trust_server_certs(true)`. When this setting is true, the client will automatically trust the server regardless of the key it presents.

In production this mechanism should probably not be disabled on untrusted networks, as it could allow for a man-in-the-middle attack.

When we connect to a server for the first you will see some more entries added under `./pki` resembling this:

```
./pki/rejected/
./pki/trusted/ServerFoo [f5baa2ed3896ef3048a148ea69a516a92a222fcc].der
```

The server's .der file was automatically stored in `./pki/trusted` because we told the client to automatically trust the server. The name of this file is derived from information in the certificate and its thumbprint to make a unique file. 

If we had told the client not to trust the server, the cert would have appeared under `/pki/rejected` and we would need to move it manually into the `/pki/trusted` folder.

It is possible to automate this process to some extent by creating a custom certificate store validator, to for example validate the issuer chain of the server certificate.

#### Make your server trust your client

Even though we have told the client to automatically trust the server, it does not mean the server will trust the client. Similarly to the client, the server will also need to trust the clients application certificate.

Refer to the documentation in your server to see how to do this. In many OPC UA servers this will involve moving the client's cert from a `/rejected` to a `/trusted` folder like we did for the client. Some servers may require you do this some other way, e.g. through a web interface or configuration.

### Retry policy

We also set a retry policy, so that if the client cannot connect to the server or is disconnected from the server, it will try to connect up to 3 times before giving up. If a connection succeeds the retry counter is reset so it's 3 tries for any one reconnection attempt, not total. Setting the limit to -1 would retry continuously forever.

There are also settings to control the retry reconnection rate, i.e. the interval to wait from one failed attempt to the next. It is not advisable to make retries too fast.

## Connect to a server

A `Client` can connect to any server it likes. There are a number of ways to do this:

1. Predefined endpoints set up by the `ClientBuilder`
2. Ad hoc via a url, security policy and identity token.

We'll go ad hoc. So in your client code you will have some code like this.

```rust
#[tokio::main]
async fn main() {
    //... create Client
    
    // Create an endpoint. The EndpointDescription can be made from a tuple consisting of
    // the endpoint url, security policy, message security mode and user token policy.
    let endpoint: EndpointDescription = (
        "opc.tcp://localhost:4855/",
        "None",
        MessageSecurityMode::None,
        UserTokenPolicy::anonymous()
    ).into();

    // Create the session
    let (session, event_loop) = client.connect_to_matching_endpoint(endpoint, IdentityToken::Anonymous).await.unwrap();

    // Spawn the event loop on a tokio task.
    let mut handle = event_loop.spawn();
    tokio::select! {
        r = &mut handle => {
            println!("Session failed to connect! {r}");
            return;
        }
        _ = session.wait_for_connection().await => {}
    }
    
 
    //... use session
}
```

This command asks the API to connect to the server `opc.tcp://localhost:4855/` with a security policy / message mode of None / None, and to connect as an anonymous user.

Note that this does not connect to the server, only identify a server endpoint to connect to and create the necessary types to manage that connection.

The `event_loop` is responsible for maintaining the connection to the server. We run it in a background thread for convenience. In this case, if the event loop terminates, we have failed to connect to the server, even after retries.

In order to avoid waiting forever on a connection, we watch the handle in a `select!`.

Once `wait_for_connection` returns, if the event loop has not terminated, we have an open and activated session.

## Calling the server

Once we have a session we can ask the server to do things by sending requests to it. Requests correspond to services implemented by the server. Each request is answered by a response containing the answer, or a service fault if the call failed.

The API is asynchronous, and only requires a shared reference to the session. This means that you can make multiple independent requests concurrently. The session only keeps a single connection to the server, but OPC-UA supports _pipelining_ meaning that you can send several requests to the server at the same time, then receive them out of order.

### Calling a service

Each service call in the server has a corresponding client side function. For example to create a subscription there is a `create_subscription()` function in the client's `Session`. When this is called, the API will fill in a `CreateSubscriptionRequest` message, send it to the server, wait for the corresponding `CreateSubscriptionResponse` and return from the call with the contents of the response.

Here is code that creates a subscription and adds a monitored item to the subscription.

```rust
{
    let subscription_id = session.create_subscription(std::time::Duration::from_millis(2000), 10, 30, 0, 0, true, DataChangeCallback::new(|changed_monitored_items| {
        println!("Data change from server:");
        changed_monitored_items.iter().for_each(|item| print_value(item));
    })).await?;
    
    // Create some monitored items
    let items_to_create: Vec<MonitoredItemCreateRequest> = ["v1", "v2", "v3", "v4"].iter()
        .map(|v| NodeId::new(2, *v).into()).collect();
    let _ = session.create_monitored_items(subscription_id, TimestampsToReturn::Both, items_to_create).await?;
}
```

Note the call to `create_subscription()` requires an implementation of a callback. There is a `DataChangeCallback`
helper for this purpose that calls your function with any changed items, but you can also implement it yourself for more complex use cases.

## Monitoring the event loop

Using `event_loop.spawn` is convenient if you do not care what the session is doing, but in general you want to know what is happening so that your code can react to it. The `event_loop` _drives_ the entire session including sending and receiving messages, monitoring subscriptions, and establishing and maintaining the connection.

You can watch these events yourself by using `event_loop.enter`, which returns a `Stream` of `SessionPollResult` items.

```rust

tokio::task::spawn(async move {
    // Using `next` requires the futures_util package.
    while let Some(evt) = event_loop.next().await {
        match evt {
            Ok(SessionPollResult::ConnectionLost(status)) => { /* connection lost */ },
            Ok(SessionPollResult::Reconnected(mode)) => { /* connection established */ },
            Ok(SessionPollResult::ReconnectFailed(status)) => { /* connection attempt failed */ },
            Err(e) => { /* Exhausted connect retries, the stream will exit now */ },
            _ => { /* Other events */ }
        }
    }
})

```

## That's it

Now you have created a simple client application. Look at the client examples under `samples`, starting with `simple-client` for a very basic client.
