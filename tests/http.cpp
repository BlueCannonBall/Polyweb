#include "polyweb.hpp"
#include "sse.hpp"
#include "support.hpp"
#include "test.hpp"
#include <atomic>
#include <chrono>
#include <generator>
#include <initializer_list>
#include <memory>
#ifndef _WIN32
    #include <netinet/tcp.h>
#endif
#include <openssl/ssl.h>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace {
    uint16_t listening_port(const pn::tcp::Server& server) {
        struct sockaddr_in address = {};
        socklen_t address_length = sizeof address;
        CHECK(::getsockname(server.fd, (struct sockaddr*) &address, &address_length) == PN_OK);
        return ntohs(address.sin_port);
    }

    // Winsock writes a single byte for a boolean option rather than a whole int, so the
    // value starts at zero: a sentinel would survive in the bytes getsockopt never touches
    bool socket_flag(pn::sockfd_t fd, int level, int option) {
        int value = 0;
        socklen_t length = sizeof value;
        CHECK(::getsockopt(fd, level, option, (char*) &value, &length) == PN_OK);
        return value;
    }

    pn::Status set_socket_timeout(pn::Socket& socket) {
#ifdef _WIN32
        DWORD timeout = 10'000;
#else
        struct timeval timeout = {10, 0};
#endif
        if (pn::Status result = socket.setsockopt(SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout); !result) {
            return result;
        }
        return socket.setsockopt(SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof timeout);
    }
} // namespace

TEST(sse_event_build_formats_data_lines) {
    CHECK(pw::SSEEvent("hello").build() == "event: message\r\ndata: hello\r\n\r\n");
    CHECK(pw::SSEEvent("update", "one\ntwo\rthree\r\nfour").build() ==
          "event: update\r\ndata: one\r\ndata: two\r\ndata: three\r\ndata: four\r\n\r\n");
    CHECK(pw::SSEEvent("update", "line\n").build() ==
          "event: update\r\ndata: line\r\ndata: \r\n\r\n");
    CHECK(pw::SSEEvent().build() == "event: message\r\ndata: \r\n\r\n");
}

TEST(sse_parser_waits_for_complete_events_and_resets_fields) {
    std::vector<pw::SSEEvent> events;
    pw::SSEParser parser([&](pw::SSEEvent event) {
        events.push_back(std::move(event));
        return true;
    });

    CHECK(parser(std::string("event: update\ndata: first\n")));
    CHECK(events.empty());
    CHECK(parser(std::string("data: second\n\n")));
    CHECK(events.size() == 1);
    CHECK(events[0].type == "update");
    CHECK(events[0].data == "first\nsecond");

    CHECK(parser(std::string("data: next\n\n")));
    CHECK(events.size() == 2);
    CHECK(events[1].type == "message");
    CHECK(events[1].data == "next");
}

TEST(sse_parser_handles_each_line_ending_across_single_byte_chunks) {
    std::vector<pw::SSEEvent> events;
    pw::SSEParser parser([&](pw::SSEEvent event) {
        events.push_back(std::move(event));
        return true;
    });
    const std::string input = "event: mixed\r\ndata: one\rdata: two\ndata: three\r\n\r\n"
                              "data: after\r\n\r\n";

    for (char byte : input) {
        CHECK(parser(std::string(1, byte)));
    }
    CHECK(events.size() == 2);
    CHECK(events[0].type == "mixed");
    CHECK(events[0].data == "one\ntwo\nthree");
    CHECK(events[1].type == "message");
    CHECK(events[1].data == "after");
}

TEST(sse_parser_ignores_comments_unknown_fields_and_empty_blocks) {
    std::vector<pw::SSEEvent> events;
    pw::SSEParser parser([&](pw::SSEEvent event) {
        events.push_back(std::move(event));
        return true;
    });

    CHECK(parser(std::string(": heartbeat\nretry: 1000\n\n"
                             "event: ignored\n\n"
                             "event: update\ndata:first\ndata:  spaced\ndata\n\n"
                             "event:\ndata: \n\n")));
    CHECK(events.size() == 2);
    CHECK(events[0].type == "update");
    CHECK(events[0].data == "first\n spaced\n");
    CHECK(events[1].type == "message");
    CHECK(events[1].data.empty());
}

TEST(sse_parser_stops_when_callback_returns_false) {
    std::vector<std::string> data;
    pw::SSEParser parser([&](pw::SSEEvent event) {
        data.push_back(std::move(event.data));
        return false;
    });

    CHECK(!parser(std::string("data: first\n\ndata: second\n\n")));
    CHECK(data.size() == 1);
    CHECK(data[0] == "first");
    CHECK(!parser(std::string {}));
    CHECK(data.size() == 2);
    CHECK(data[1] == "second");
}

TEST(sse_event_build_round_trips_through_parser) {
    const pw::SSEEvent original("update", "first\nsecond\n");
    std::vector<pw::SSEEvent> events;
    pw::SSEParser parser([&](pw::SSEEvent event) {
        events.push_back(std::move(event));
        return true;
    });

    const std::string wire = original.build();
    CHECK(parser(std::vector<char>(wire.begin(), wire.end())));
    CHECK(events.size() == 1);
    CHECK(events[0].type == original.type);
    CHECK(events[0].data == original.data);
}

TEST(query_parameters_round_trip) {
    pw::QueryParameters parameters("one=hello+world&empty&encoded=%2Fpath%3F");

    CHECK(parameters->at("one") == "hello world");
    CHECK(parameters->at("empty").empty());
    CHECK(parameters->at("encoded") == "/path?");

    pw::QueryParameters rebuilt(parameters.build());
    CHECK(rebuilt->at("one") == "hello world");
    CHECK(rebuilt->at("empty").empty());
    CHECK(rebuilt->at("encoded") == "/path?");
}

TEST(query_parameters_keep_everything_after_the_first_equals) {
    pw::QueryParameters parameters("token=YWJjZA==&next=/a?b=c&=novalue");

    CHECK(parameters->at("token") == "YWJjZA==");
    CHECK(parameters->at("next") == "/a?b=c");
    CHECK(parameters->at("") == "novalue");

    pw::QueryParameters rebuilt(parameters.build());
    CHECK(rebuilt->at("token") == "YWJjZA==");
    CHECK(rebuilt->at("next") == "/a?b=c");
    CHECK(rebuilt->at("") == "novalue");
}

TEST(query_parameters_build_spaces_as_pluses) {
    pw::QueryParameters parameters;
    (*parameters)["q"] = "hello world";
    CHECK(parameters.build() == "q=hello+world");

    parameters.plus_as_space = false;
    CHECK(parameters.build() == "q=hello%20world");

    // A plus of its own is escaped either way, or it would come back as a space
    (*parameters)["q"] = "a+b";
    CHECK(parameters.build() == "q=a%2Bb");
    parameters.plus_as_space = true;
    CHECK(parameters.build() == "q=a%2Bb");
    CHECK(pw::QueryParameters(parameters.build())->at("q") == "a+b");
}

TEST(query_parameters_parse_honours_plus_as_space) {
    CHECK(pw::QueryParameters("a+b=c+d")->at("a b") == "c d");

    pw::QueryParameters strict;
    strict.plus_as_space = false;
    strict.parse("a+b=c+d");
    CHECK(strict->at("a+b") == "c+d");
}

TEST(request_build_carries_plus_as_space_to_the_wire) {
    pw::Request request;
    request.method = "GET";
    request.target = "/search";
    (*request.query_parameters)["q"] = "hello world";

    CHECK(request.build_string(PW_HTTP_MESSAGE_PART_START_LINE) == "GET /search?q=hello+world HTTP/1.1\r\n");

    request.query_parameters.plus_as_space = false;
    CHECK(request.build_string(PW_HTTP_MESSAGE_PART_START_LINE) == "GET /search?q=hello%20world HTTP/1.1\r\n");
}

TEST(url_parse_excludes_fragments) {
    pw::URLInfo url;
    CHECK(url.parse("https://example.com/path?x=1#frag"));
    CHECK(url.path == "/path");
    CHECK(url.query_parameters->at("x") == "1");

    CHECK(url.parse("https://example.com/path#frag"));
    CHECK(url.path == "/path");
    CHECK(url.query_parameters->empty()); // Parsing again must not leave the last URL's parameters behind

    CHECK(url.parse("https://example.com/p#a?b=c")); // The question mark belongs to the fragment
    CHECK(url.path == "/p");
    CHECK(url.query_parameters->empty());
}

TEST(url_parse_handles_missing_path) {
    pw::URLInfo url;
    CHECK(url.parse("https://example.com?x=1"));
    CHECK(url.host == "example.com");
    CHECK(url.path == "/");
    CHECK(url.query_parameters->at("x") == "1");

    CHECK(url.parse("https://example.com#frag"));
    CHECK(url.host == "example.com");
    CHECK(url.path == "/");
    CHECK(url.query_parameters->empty());

    CHECK(!url.parse("https://")); // A URL without a host is not a URL
    CHECK(!url.parse("https:///path"));
}

TEST(url_parse_and_build) {
    pw::URLInfo url;
    CHECK(url.parse("https://user:pass@example.com:8443/a/b?x=one+two&y=%2F"));
    CHECK(url.scheme == "https");
    CHECK(url.username() == "user");
    CHECK(url.password() == "pass");
    CHECK(url.hostname() == "example.com");
    CHECK(url.port() == 8443);
    CHECK(url.path == "/a/b");
    CHECK(url.query_parameters->at("x") == "one two");
    CHECK(url.query_parameters->at("y") == "/");
    pw::URLInfo rebuilt;
    CHECK(rebuilt.parse(url.build()));
    CHECK(rebuilt.query_parameters->at("x") == "one two");
    CHECK(rebuilt.query_parameters->at("y") == "/");
}

TEST(http_request_parse_handles_fragmented_input) {
    ScriptedConnection conn(to_bytes("POST /submit?name=codex HTTP/1.1\r\nHost: example.test\r\nContent-Length: 5\r\n\r\nhello"));
    pn::tcp::BufReceiver receiver(3);
    pw::Request request;

    CHECK(request.parse(conn, receiver));
    CHECK(request.method == "POST");
    CHECK(request.target == "/submit");
    CHECK(request.query_parameters->at("name") == "codex");
    CHECK(request.headers.at("host") == "example.test");
    CHECK(request.body_to_string() == "hello");
}

TEST(url_path_is_decoded_and_survives_a_request) {
    pw::URLInfo url;
    CHECK(url.parse("https://example.com/files/my%20report.pdf"));
    CHECK(url.path == "/files/my report.pdf"); // Decoded, exactly as pw::Request keeps its target
    CHECK(url.build() == "https://example.com/files/my%20report.pdf");
    CHECK(url.path_with_query_parameters() == "/files/my%20report.pdf");

    // Handing the path to a request must not encode it a second time
    pw::Request request;
    request.method = "GET";
    request.target = url.path;
    CHECK(request.build_string(PW_HTTP_MESSAGE_PART_START_LINE) == "GET /files/my%20report.pdf HTTP/1.1\r\n");

    // A plus in a path is a plus, not a space, on the way in and on the way out
    CHECK(url.parse("https://example.com/a+b"));
    CHECK(url.path == "/a+b");
    CHECK(url.build() == "https://example.com/a%2Bb");
}

TEST(http_request_parse_keeps_equals_signs_in_query_values) {
    ScriptedConnection conn(to_bytes("GET /search?token=YWJjZA==&next=/a?b=c HTTP/1.1\r\nHost: example.test\r\n\r\n"));
    pn::tcp::BufReceiver receiver(64);
    pw::Request request;

    CHECK(request.parse(conn, receiver));
    CHECK(request.target == "/search");
    CHECK(request.query_parameters->at("token") == "YWJjZA==");
    CHECK(request.query_parameters->at("next") == "/a?b=c");
}

TEST(http_request_parse_handles_empty_headers_and_pipelining) {
    ScriptedConnection conn(to_bytes("GET /one HTTP/1.1\r\n\r\nGET /two HTTP/1.1\r\nHost: example.test\r\n\r\n"), 2);
    pn::tcp::BufReceiver receiver(5);
    pw::Request first;
    pw::Request second;

    CHECK(first.parse(conn, receiver));
    CHECK(first.target == "/one");
    CHECK(first.headers.empty());
    CHECK(second.parse(conn, receiver));
    CHECK(second.target == "/two");
    CHECK(second.headers.at("host") == "example.test");
}

TEST(http_response_parse_handles_fragmentation_and_empty_headers) {
    for (size_t chunk_size = 1; chunk_size <= 8; ++chunk_size) {
        ScriptedConnection conn(to_bytes("HTTP/1.1 201 Created\r\nContent-Length: 5\r\n\r\nhello"), chunk_size);
        pn::tcp::BufReceiver receiver(3);
        pw::Response response;

        CHECK(response.parse(conn, receiver));
        CHECK(response.status_code == 201);
        CHECK(response.reason_phrase == "Created");
        CHECK(response.body_string() == "hello");
    }

    ScriptedConnection conn(to_bytes("HTTP/1.1 204 No Content\r\n\r\n"));
    pn::tcp::BufReceiver receiver;
    pw::Response response;
    CHECK(response.parse(conn, receiver));
    CHECK(response.headers.empty());
}

TEST(http_chunked_receiver_streams_chunks) {
    ScriptedConnection conn(to_bytes("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3\r\none\r\n3\r\ntwo\r\n0\r\n\r\n"), 2);
    pn::tcp::BufReceiver receiver(4);
    pw::RequestReceiver request;
    std::vector<char> body;
    request.recv_cb = [&body](std::vector<char> chunk) {
        body.insert(body.end(), chunk.begin(), chunk.end());
        return true;
    };

    CHECK(request.parse(conn, receiver));
    CHECK(to_string(body) == "onetwo");
}

TEST(http_body_callbacks_receive_short_reads) {
    auto check = [](auto& message, pn::StringView start_line, bool chunked) {
        const std::string head = std::string(start_line) + (chunked
            ? "Transfer-Encoding: chunked\r\n\r\n3\r\n"
            : "Content-Length: 3\r\n\r\n");
        const auto tail = to_bytes(chunked ? "bc\r\n0\r\n\r\n" : "bc");
        ScriptedConnection conn(to_bytes(head + "a"), 1);
        pn::tcp::BufReceiver receiver(1);
        std::string body;
        message.recv_cb = [&](std::vector<char> chunk) {
            if (body.empty()) {
                CHECK(to_string(chunk) == "a");
                conn.input.insert(conn.input.end(), tail.begin(), tail.end());
            }
            body.append(chunk.begin(), chunk.end());
            return true;
        };
        CHECK(message.parse(conn, receiver));
        CHECK(body == "abc");

        ScriptedConnection truncated(to_bytes(head + "a"), 1);
        pn::tcp::BufReceiver truncated_receiver(1);
        message.recv_cb = [](std::vector<char>) { return true; };
        auto result = message.parse(truncated, truncated_receiver);
        CHECK(!result);
        CHECK(result.error().operation == (chunked ? "read HTTP chunk" : "read HTTP body"));
    };

    for (bool chunked : {false, true}) {
        pw::Request request;
        check(request, "POST / HTTP/1.1\r\n", chunked);
        pw::Response response;
        check(response, "HTTP/1.1 200 OK\r\n", chunked);
    }
}

TEST(http_parsers_reject_malformed_and_limited_messages) {
    {
        ScriptedConnection conn(to_bytes("GET / HTTP/1.1\r\nContent-Length: no\r\n\r\n"));
        pn::tcp::BufReceiver receiver;
        pw::Request request;
        CHECK(!request.parse(conn, receiver));
    }
    {
        ScriptedConnection conn(to_bytes("GET / HTTP/1.1\r\nContent-Length: 5\r\n\r\nabc"));
        pn::tcp::BufReceiver receiver;
        pw::Request request;
        CHECK(!request.parse(conn, receiver));
    }
    {
        ScriptedConnection conn(to_bytes("GET / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nnope\r\n"));
        pn::tcp::BufReceiver receiver;
        pw::Request request;
        CHECK(!request.parse(conn, receiver));
    }
    {
        ScriptedConnection conn(to_bytes("GET / HTTP/1.1\r\nHost: example.test\r\n\r\n"));
        pn::tcp::BufReceiver receiver;
        pw::Request request;
        pw::MessageConfig config;
        config.header_climit = 0;
        CHECK(!request.parse(conn, receiver, PW_HTTP_MESSAGE_PART_ALL, config));
    }
    {
        ScriptedConnection conn(to_bytes("GET / HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello"));
        pn::tcp::BufReceiver receiver;
        pw::Request request;
        pw::MessageConfig config;
        config.body_rlimit = 4;
        CHECK(!request.parse(conn, receiver, PW_HTTP_MESSAGE_PART_ALL, config));
    }
    {
        ScriptedConnection conn(to_bytes("HTTP/1.1 200x OK\r\n\r\n"));
        pn::tcp::BufReceiver receiver;
        pw::Response response;
        CHECK(!response.parse(conn, receiver));
    }
    {
        ScriptedConnection conn(to_bytes("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\nFFFFFFFFFFFFFFFF\r\n"));
        pn::tcp::BufReceiver receiver;
        pw::Request request;
        CHECK(!request.parse(conn, receiver));
    }
    {
        ScriptedConnection conn(to_bytes("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\nFFFFFFFFFFFFFFFF\r\n"));
        pn::tcp::BufReceiver receiver;
        pw::Response response;
        CHECK(!response.parse(conn, receiver));
    }
}

TEST(http_receiver_stops_when_its_callback_rejects_a_chunk) {
    ScriptedConnection conn(to_bytes("POST / HTTP/1.1\r\nContent-Length: 3\r\n\r\nabc"), 2);
    pn::tcp::BufReceiver receiver(3);
    pw::RequestReceiver request;
    request.recv_cb = [](std::vector<char>) {
        return false;
    };

    CHECK(!request.parse(conn, receiver));
}

TEST(http_receiver_discards_only_what_is_left_of_a_body) {
    ScriptedConnection conn(to_bytes("POST / HTTP/1.1\r\nContent-Length: 6\r\n\r\nabcdefGET /next HTTP/1.1\r\n\r\n"), 4);
    pn::tcp::BufReceiver receiver(4);
    pw::MessageConfig config;
    config.body_chunk_rlimit = 3;

    pw::RequestReceiver request;
    CHECK(request.parse(conn, receiver, PW_HTTP_MESSAGE_PART_HEAD, config));

    // A callback which throws takes its chunk off the wire with it, so a drain which began
    // again from byte zero would eat the message behind this one and wait forever for what
    // it had already been given
    request.recv_cb = [](std::vector<char>) -> bool {
        throw std::runtime_error("route gave up");
    };
    bool threw = false;
    try {
        (void) request.parse(conn, receiver, PW_HTTP_MESSAGE_PART_BODY, config);
    } catch (const std::runtime_error&) {
        threw = true;
    }
    CHECK(threw);
    CHECK(!(request.parts_parsed & PW_HTTP_MESSAGE_PART_BODY));

    CHECK(request.discard_body(conn, receiver, config));
    CHECK(request.parts_parsed & PW_HTTP_MESSAGE_PART_BODY);
    CHECK(request.recv_cb); // Left as its owner set it, and never called, or this would throw

    pw::RequestReceiver next;
    CHECK(next.parse(conn, receiver, PW_HTTP_MESSAGE_PART_HEAD, config));
    CHECK(next.target == "/next");
}

TEST(http_receiver_discards_a_chunked_body_only_before_it_is_started) {
    {
        ScriptedConnection conn(to_bytes("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3\r\none\r\n0\r\n\r\nGET /next HTTP/1.1\r\n\r\n"), 2);
        pn::tcp::BufReceiver receiver(4);

        pw::RequestReceiver request;
        CHECK(request.parse(conn, receiver, PW_HTTP_MESSAGE_PART_HEAD));
        CHECK(request.discard_body(conn, receiver));

        pw::RequestReceiver next;
        CHECK(next.parse(conn, receiver, PW_HTTP_MESSAGE_PART_HEAD));
        CHECK(next.target == "/next");
    }
    {
        ScriptedConnection conn(to_bytes("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3\r\none\r\n3\r\ntwo\r\n0\r\n\r\n"), 2);
        pn::tcp::BufReceiver receiver(4);

        pw::RequestReceiver request;
        CHECK(request.parse(conn, receiver, PW_HTTP_MESSAGE_PART_HEAD));
        request.recv_cb = [](std::vector<char>) {
            return false;
        };
        CHECK(!request.parse(conn, receiver, PW_HTTP_MESSAGE_PART_BODY));

        // How far into its framing a chunked body got is not tracked, so there is no
        // resuming it and the connection can only be closed
        CHECK(!request.discard_body(conn, receiver));
    }
}

TEST(http_chunked_sender_streams_chunks) {
    auto chunks = []() -> std::generator<std::vector<char>> {
        co_yield std::vector<char> {'o', 'n', 'e'};
        co_yield std::vector<char> {};
        co_yield std::vector<char> {'t', 'w', 'o'};
    };
    pw::Request request("POST", "/", chunks);

    CHECK(request.build_string() == "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3\r\none\r\n3\r\ntwo\r\n0\r\n\r\n");
    // Building spends the stream, so each build below gets its own
    CHECK(!request.send_cb);

    ScriptedConnection conn({}, 100);
    pw::Request conn_request("POST", "/", chunks);
    CHECK(conn_request.build(conn));
    CHECK(to_string(conn.output) == "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3\r\none\r\n3\r\ntwo\r\n0\r\n\r\n");

    pw::Response response(200, chunks);
    CHECK(response.build_string(PW_HTTP_MESSAGE_PART_BODY) == "3\r\none\r\n3\r\ntwo\r\n0\r\n\r\n");

    ScriptedConnection response_conn({}, 100);
    pw::Response conn_response(200, chunks);
    CHECK(conn_response.build(response_conn, PW_HTTP_MESSAGE_PART_BODY));
    CHECK(to_string(response_conn.output) == "3\r\none\r\n3\r\ntwo\r\n0\r\n\r\n");
}

TEST(http_empty_generator_writes_chunk_terminator) {
    auto no_chunks = []() -> std::generator<std::vector<char>> {
        co_return;
    };
    pw::Request request("POST", "/", no_chunks);
    CHECK(request.build_string(PW_HTTP_MESSAGE_PART_BODY) == "0\r\n\r\n");

    ScriptedConnection conn({}, 100);
    pw::Request conn_request("POST", "/", no_chunks);
    CHECK(conn_request.build(conn, PW_HTTP_MESSAGE_PART_BODY));
    CHECK(to_string(conn.output) == "0\r\n\r\n");
}

TEST(http_streaming_callback_owns_move_only_captures) {
    // Steps a move-only handle from inside the coroutine, which the frame owns
    pw::Response response(200, [chunk = std::make_unique<std::string>("data")](this auto self) -> std::generator<std::vector<char>> {
        co_yield std::vector<char>(chunk->begin(), chunk->end());
    });

    CHECK(response.build_string(PW_HTTP_MESSAGE_PART_BODY) == "4\r\ndata\r\n0\r\n\r\n");
    CHECK(!response.send_cb);
}

TEST(http_streaming_callback_borrows_its_captures) {
    // A plain lambda's frame references the closure rather than owning it, so the
    // callback the loop iterates from has to outlive the loop
    pw::Response response(200, [rows = std::string("rows")]() -> std::generator<std::vector<char>> {
        co_yield std::vector<char>(rows.begin(), rows.end());
    });

    CHECK(response.build_string(PW_HTTP_MESSAGE_PART_BODY) == "4\r\nrows\r\n0\r\n\r\n");
    CHECK(!response.send_cb);
}

TEST(http_request_streaming_callback_borrows_its_captures) {
    pw::Request request("POST", "/", [rows = std::string("rows")]() -> std::generator<std::vector<char>> {
        co_yield std::vector<char>(rows.begin(), rows.end());
    });

    CHECK(request.build_string(PW_HTTP_MESSAGE_PART_BODY) == "4\r\nrows\r\n0\r\n\r\n");
    CHECK(!request.send_cb);
}

TEST(http_request_connection_streaming_callback_borrows_its_captures) {
    pw::Request request("POST", "/", [rows = std::string("rows")]() -> std::generator<std::vector<char>> {
        co_yield std::vector<char>(rows.begin(), rows.end());
    });
    ScriptedConnection conn({}, 100);

    CHECK(request.build(conn, PW_HTTP_MESSAGE_PART_BODY));
    CHECK(to_string(conn.output) == "4\r\nrows\r\n0\r\n\r\n");
    CHECK(!request.send_cb);
}

TEST(http_response_connection_streaming_callback_borrows_its_captures) {
    pw::Response response(200, [rows = std::string("rows")]() -> std::generator<std::vector<char>> {
        co_yield std::vector<char>(rows.begin(), rows.end());
    });
    ScriptedConnection conn({}, 100);

    CHECK(response.build(conn, PW_HTTP_MESSAGE_PART_BODY));
    CHECK(to_string(conn.output) == "4\r\nrows\r\n0\r\n\r\n");
    CHECK(!response.send_cb);
}

TEST(http_response_status_category) {
    pw::Response response(204);
    CHECK(response.status_code_category() == 200);
}

TEST(http_client_and_server_loopback) {
    pn::tcp::Server listener;
    CHECK(listener.bind("127.0.0.1", (unsigned short) 0));
    CHECK(::listen(listener.fd, 1) == PN_OK);

    std::string server_error;
    ServerThread server_thread(listener, [&] {
        struct sockaddr_storage peer_address = {};
        socklen_t peer_address_length = sizeof peer_address;
        if (pn::sockfd_t fd = ::accept(listener.fd, (struct sockaddr*) &peer_address, &peer_address_length); fd == PN_INVALID_SOCKFD) {
            server_error = pn::make_last_socket_error("accept test connection").message();
            return;
        } else {
            pn::tcp::Connection connection(fd, *(struct sockaddr*) &peer_address, peer_address_length);
            if (pn::Status result = set_socket_timeout(connection); !result) {
                server_error = result.error().message();
                return;
            }

            pn::tcp::BufReceiver receiver;
            pw::Request request;
            if (pn::Status result = request.parse(connection, receiver); !result) {
                server_error = result.error().message();
                return;
            } else if (request.method != "POST" || request.target != "/echo" || request.body_to_string() != "hello") {
                server_error = "invalid HTTP request";
                return;
            }

            pw::Response response(201, "created", {{"X-Test", "yes"}});
            if (pn::Status result = response.build(connection); !result) {
                server_error = result.error().message();
            }
        }
    });

    pw::Client client;
    CHECK(client.connect("127.0.0.1", listening_port(listener)));
    CHECK(set_socket_timeout(client));
    CHECK(client.send(pw::Request("POST", "/echo", "hello")));
    pw::Response response;
    CHECK(client.recv(response));

    server_thread.join();
    CHECK(server_error.empty());
    CHECK(response.status_code == 201);
    CHECK(response.headers.at("x-test") == "yes");
    CHECK(response.body_string() == "created");
}

TEST(proxied_fetch_reads_only_the_connect_response_head) {
    pn::tcp::Server listener;
    CHECK(listener.bind("127.0.0.1", (unsigned short) 0));
    CHECK(::listen(listener.fd, 1) == PN_OK);

    std::string server_error;
    ServerThread server_thread(listener, [&] {
        struct sockaddr_storage peer_address = {};
        socklen_t peer_address_length = sizeof peer_address;
        pn::sockfd_t fd = ::accept(listener.fd, (struct sockaddr*) &peer_address, &peer_address_length);
        if (fd == PN_INVALID_SOCKFD) {
            server_error = pn::make_last_socket_error("accept test connection").message();
            return;
        }

        pn::tcp::Connection connection(fd, *(struct sockaddr*) &peer_address, peer_address_length);
        if (pn::Status result = set_socket_timeout(connection); !result) {
            server_error = result.error().message();
            return;
        }

        pn::tcp::BufReceiver receiver;
        pw::Request connect_request;
        if (!connect_request.parse(connection, receiver) || connect_request.method != "CONNECT") {
            server_error = "expected CONNECT request";
            return;
        }

        // A successful CONNECT switches to tunnel bytes after its headers, even if
        // a proxy incorrectly advertises a response body.
        pw::Response connect_response(200, pw::Headers {{"Content-Length", "5"}});
        if (pn::Status result = connect_response.build(connection, PW_HTTP_MESSAGE_PART_HEAD); !result) {
            server_error = result.error().message();
            return;
        }

        pw::Request request;
        if (!request.parse(connection, receiver) || request.method != "GET" || request.target != "/through-tunnel") {
            server_error = "expected tunneled GET request";
            return;
        }

        if (pn::Status result = pw::Response(201, "tunneled").build(connection); !result) {
            server_error = result.error().message();
        }
    });

    pw::ClientConfig config;
    config.tcp.recv_timeout = std::chrono::seconds(2);
    const std::string proxy_url = "http://127.0.0.1:" + std::to_string(listening_port(listener));
    pw::Response response;
    auto result = pw::proxied_fetch("http://example.test/through-tunnel", proxy_url, response, {}, config);
    server_thread.join();

    CHECK(result);
    CHECK(server_error.empty());
    CHECK(response.status_code == 201);
    CHECK(response.body_string() == "tunneled");
}

TEST(closing_a_connection_discards_what_it_had_buffered) {
    // Two pipelined responses arrive together, so the second stays in the receiver
    ScriptedConnection conn(to_bytes("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi"
                                     "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"),
        4'000); // Delivered in one read, so the second response lands in the receiver
    pw::BasicConnection<ScriptedConnection> connection(std::move(conn), pn::tcp::BufReceiver());

    pw::Response first;
    CHECK(connection.recv(first));
    CHECK(first.status_code == 200);
    CHECK(connection.buf_receiver.available() != 0);

    size_t buffered = connection.buf_receiver.available();

    // A layer above the byte stream, such as the WebSocket one, leaves it intact
    CHECK(connection.close(PW_PROTOCOL_LAYER_WS));
    CHECK(connection.buf_receiver.available() == buffered);

    // Closing the transport makes it stale, and serving that leftover to whatever this
    // object is used for next would attribute one connection's response to another
    CHECK(connection.close());
    CHECK(connection.buf_receiver.available() == 0);
}

TEST(the_default_tls_context_is_built_once_and_shared) {
    // Every request that does not bring its own context must land on the same one,
    // including when the first several arrive together and race to build it
    std::vector<const pn::TLSContext*> resolved(8);
    std::vector<std::thread> threads;
    for (size_t i = 0; i < resolved.size(); ++i) {
        threads.emplace_back([&resolved, i] {
            pw::ClientConfig config;
            if (pn::Result<const pn::TLSContext*> result = config.resolve_tls_context()) {
                resolved[i] = *result;
            }
        });
    }
    for (std::thread& thread : threads) {
        thread.join();
    }

    CHECK(resolved.front());
    CHECK(resolved.front()->is_valid());
    for (const pn::TLSContext* context : resolved) {
        CHECK(context == resolved.front());
    }
}

TEST(a_client_config_prefers_the_tls_context_it_is_given) {
    pn::TLSContext context;
    CHECK(context.init_client(SSL_VERIFY_NONE));

    pw::ClientConfig config;
    config.tls_context = &context;

    pn::Result<const pn::TLSContext*> resolved = config.resolve_tls_context();
    CHECK(resolved);
    CHECK(*resolved == &context);
}

TEST(a_connection_config_applies_the_options_it_names) {
    pn::tcp::Server listener;
    CHECK(listener.bind("127.0.0.1", (unsigned short) 0));
    CHECK(::listen(listener.fd, 1) == PN_OK);

    // Connected, since TCP_NODELAY means nothing on a socket that is not
    pn::tcp::Client client;
    CHECK(client.connect("127.0.0.1", listening_port(listener)));

    pw::ConnectionConfig config;
    config.recv_timeout = std::chrono::milliseconds(1'500);
    config.tcp_no_delay = false;
    config.tcp_keep_alive = true;
    CHECK(config.apply(client));

#ifdef _WIN32
    DWORD recv_timeout = 0;
#else
    struct timeval recv_timeout = {};
#endif
    socklen_t length = sizeof recv_timeout;
    CHECK(::getsockopt(client.fd, SOL_SOCKET, SO_RCVTIMEO, (char*) &recv_timeout, &length) == PN_OK);
#ifdef _WIN32
    CHECK(recv_timeout == 1'500);
#else
    // Milliseconds have to survive the trip through timeval's split seconds and microseconds
    CHECK(recv_timeout.tv_sec == 1);
    CHECK(recv_timeout.tv_usec == 500'000);
#endif

    CHECK(!socket_flag(client.fd, IPPROTO_TCP, TCP_NODELAY));
    CHECK(socket_flag(client.fd, SOL_SOCKET, SO_KEEPALIVE));

    // Both flags the other way round, so this shows they are carried rather than that
    // the socket happened to start out matching what was asked for
    config.tcp_no_delay = true;
    config.tcp_keep_alive = false;
    CHECK(config.apply(client));
    CHECK(socket_flag(client.fd, IPPROTO_TCP, TCP_NODELAY));
    CHECK(!socket_flag(client.fd, SOL_SOCKET, SO_KEEPALIVE));

    // A server's defaults have to leave the socket waiting rather than expiring at once
    CHECK(pw::ServerConfig().tcp.apply(client));
    length = sizeof recv_timeout;
    CHECK(::getsockopt(client.fd, SOL_SOCKET, SO_RCVTIMEO, (char*) &recv_timeout, &length) == PN_OK);
#ifdef _WIN32
    CHECK(recv_timeout == 0);
#else
    CHECK(recv_timeout.tv_sec == 0);
    CHECK(recv_timeout.tv_usec == 0);
#endif
}

TEST(a_server_imposes_no_timeout_of_its_own) {
    // A WebSocket idles between messages by design, and handle_conn cannot tell an idle
    // keep-alive connection from a client that sent nothing, so a server waits instead
    pw::ConnectionConfig config;
    CHECK(config.recv_timeout == std::chrono::milliseconds(0));
    CHECK(config.send_timeout == std::chrono::milliseconds(0));

    // A server takes that as it comes, rather than overriding it the way a client does
    pw::ServerConfig server_config;
    CHECK(server_config.tcp.recv_timeout == std::chrono::milliseconds(0));
    CHECK(server_config.tcp.send_timeout == std::chrono::milliseconds(0));

    // The options that cost a connection nothing are still set for it
    CHECK(server_config.tcp.tcp_no_delay);
    CHECK(server_config.tcp.tcp_keep_alive);

    // A client makes one request and knows what it is waiting for
    pw::ClientConfig client_config;
    CHECK(client_config.tcp.recv_timeout == std::chrono::seconds(30));
    CHECK(client_config.tcp.send_timeout == std::chrono::seconds(30));
}

TEST(base64_round_trips_including_every_padding_length) {
    // The three residues are where a base64 implementation goes wrong, so all of them
    for (pn::StringView plain : {"", "f", "fo", "foo", "foob", "fooba", "foobar"}) {
        std::string encoded = pw::base64_encode(plain.data(), plain.size());
        std::vector<char> decoded = pw::base64_decode(encoded);
        CHECK(std::string(decoded.begin(), decoded.end()) == std::string(plain));
    }

    // The vectors from RFC 4648, so this checks the alphabet and not just self consistency
    CHECK(pw::base64_encode("f", 1) == "Zg==");
    CHECK(pw::base64_encode("fo", 2) == "Zm8=");
    CHECK(pw::base64_encode("foo", 3) == "Zm9v");
    CHECK(pw::base64_encode("foobar", 6) == "Zm9vYmFy");

    // Bytes that are not text, since a header value may carry anything
    std::vector<char> binary;
    for (int i = 0; i < 256; ++i) {
        binary.push_back((char) i);
    }
    std::vector<char> round_tripped = pw::base64_decode(pw::base64_encode(binary.data(), binary.size()));
    CHECK(round_tripped == binary);

    // Decoding stops at the first byte that is not a symbol, a null byte included
    CHECK(pw::base64_decode("Zm9vYmFy!!!").size() == 6);
    CHECK(pw::base64_decode(std::string("Zm9v\0YmFy", 9)).size() == 3);
}

TEST(percent_encoding_round_trips_and_honours_its_flags) {
    CHECK(pw::percent_decode(pw::percent_encode("hello world")) == "hello world");
    CHECK(pw::percent_decode(pw::percent_encode("a/b?c=d&e#f")) == "a/b?c=d&e#f");

    // A path keeps its separators unless told otherwise, or a URL would stop being one
    CHECK(pw::percent_encode("a/b") == "a/b");
    CHECK(pw::percent_encode("a/b", false, false) == "a%2Fb");

    // Only in a query string does a plus mean a space
    CHECK(pw::percent_decode("a+b") == "a+b");
    CHECK(pw::percent_decode("a+b", true) == "a b");
    CHECK(pw::percent_encode("a b", true) == "a+b");

    CHECK(pw::percent_decode("%41%42%43") == "ABC");
    CHECK(pw::percent_decode("%2f") == "/"); // Lower case hex is just as valid

    // Every byte survives the trip, including the ones that have to be escaped
    std::string all;
    for (int i = 1; i < 256; ++i) {
        all.push_back((char) i);
    }
    CHECK(pw::percent_decode(pw::percent_encode(all, false, false)) == all);
}

TEST(http_dates_round_trip) {
    // A fixed instant, so this does not quietly depend on when it runs
    time_t stamp = 784'111'777; // Sun, 06 Nov 1994 08:49:37 GMT
    std::string formatted = pw::build_date(stamp);
    CHECK(formatted == "Sun, 06 Nov 1994 08:49:37 GMT");
    CHECK(pw::parse_date(formatted) == stamp);

    // The epoch, and a date past the point a signed 32 bit time_t would turn over
    CHECK(pw::parse_date(pw::build_date(0)) == 0);
    CHECK(pw::parse_date(pw::build_date(2'150'000'000)) == 2'150'000'000);
}

TEST(headers_are_looked_up_without_regard_to_case) {
    pw::Headers headers;
    headers["Content-Type"] = "text/plain";

    for (const char* spelling : {"content-type", "CONTENT-TYPE", "cOnTeNt-TyPe", "Content-Type"}) {
        CHECK(headers.count(spelling));
        CHECK(headers.at(spelling) == "text/plain");
    }

    // Assigning through another spelling has to reach the same entry, not add a second
    headers["CONTENT-TYPE"] = "text/html";
    CHECK(headers.size() == 1);
    CHECK(headers.at("Content-Type") == "text/html");

    CHECK(!headers.count("Content-Length"));
}

TEST(xml_escape_covers_the_characters_that_break_markup) {
    CHECK(pw::xml_escape(std::string("<a href=\"x\">tom & jerry</a>")).find('<') == std::string::npos);
    CHECK(pw::xml_escape(std::string("&")).find('&') != std::string::npos); // As an entity
    CHECK(pw::xml_escape(std::string("plain text 123")) == "plain text 123");
    CHECK(pw::xml_escape(std::string("")).empty());
}

TEST(status_codes_carry_their_reason_phrases) {
    CHECK(pw::status_code_to_reason_phrase(200) == "OK");
    CHECK(pw::status_code_to_reason_phrase(404) == "Not Found");
    CHECK(pw::status_code_to_reason_phrase(101) == "Switching Protocols");
    CHECK(pw::status_code_to_reason_phrase(500) == "Internal Server Error");

    // Registered codes must not fall back to their category's generic phrase.
    for (const auto& [code, phrase] : std::initializer_list<std::pair<uint16_t, const char*>> {
             {102, "Processing"}, {103, "Early Hints"}, {104, "Upload Resumption Supported"},
             {207, "Multi-Status"}, {208, "Already Reported"}, {226, "IM Used"},
             {308, "Permanent Redirect"}, {408, "Request Timeout"},
             {413, "Content Too Large"}, {414, "URI Too Long"}, {416, "Range Not Satisfiable"},
             {421, "Misdirected Request"}, {422, "Unprocessable Content"},
             {423, "Locked"}, {424, "Failed Dependency"}, {425, "Too Early"},
             {428, "Precondition Required"}, {429, "Too Many Requests"},
             {431, "Request Header Fields Too Large"}, {451, "Unavailable For Legal Reasons"},
             {504, "Gateway Timeout"}, {505, "HTTP Version Not Supported"},
             {506, "Variant Also Negotiates"}, {507, "Insufficient Storage"},
             {508, "Loop Detected"}, {510, "Not Extended"},
             {511, "Network Authentication Required"},
         }) {
        CHECK(pw::status_code_to_reason_phrase(code) == phrase);
    }

    // An unknown code falls back to the phrase for its category rather than failing
    CHECK(pw::status_code_to_reason_phrase(299) == "OK");
    CHECK(pw::status_code_to_reason_phrase(499) == "Bad Request");
    CHECK(pw::status_code_to_reason_phrase(599) == "Internal Server Error");
    for (uint16_t status_code = 100; status_code < 600; ++status_code) {
        CHECK(!pw::status_code_to_reason_phrase(status_code).empty());
    }

    // Outside the range there is no category to fall back to, so it throws
    bool threw = false;
    try {
        (void) pw::status_code_to_reason_phrase(99);
    } catch (const std::out_of_range&) {
        threw = true;
    }
    CHECK(threw);

    threw = false;
    try {
        (void) pw::status_code_to_reason_phrase(600);
    } catch (const std::out_of_range&) {
        threw = true;
    }
    CHECK(threw);
}

TEST(a_tls_server_can_listen_without_tls) {
    std::atomic<bool> served_securely {true};

    pw::TLSServer server;
    server.route("/plain",
        pw::TLSRoute {
            [&served_securely](const pw::TLSConnection& conn, const pw::Request&) {
                served_securely = conn.is_secure();
                return pw::Response(200, "no tls here", {{"Content-Type", "text/plain"}});
            },
        });

    CHECK(server.bind("127.0.0.1", (unsigned short) 0));
    uint16_t port = listening_port(server);
    // Listening here rather than leaving it to the server thread, so a connection cannot
    // be refused just because the thread has not got that far yet
    CHECK(::listen(server.fd, 16) == PN_OK);

    std::thread server_thread([&server] {
        (void) server.listen(); // Returns once the socket below it is closed
    });

    pw::Response resp;
    pn::Status result = pw::fetch("http://127.0.0.1:" + std::to_string(port) + "/plain", resp);

    // A shutdown wakes the thread blocked in accept without touching the descriptor, so
    // the close can wait until that thread is gone. Closing first would write the
    // descriptor while accept is still reading it, which is the caller's problem to avoid.
    // Winsock ignores shutdown on a listener and wakes accept on the close instead
#ifdef _WIN32
    (void) server.close();
    server_thread.join();
#else
    (void) ::shutdown(server.fd, SHUT_RDWR);
    server_thread.join();
    (void) server.close();
#endif

    CHECK(result);
    CHECK(resp.status_code == 200);
    CHECK(resp.body_string() == "no tls here");
    // A connection that was never given a context must not claim to be secure
    CHECK(!served_securely);
}
