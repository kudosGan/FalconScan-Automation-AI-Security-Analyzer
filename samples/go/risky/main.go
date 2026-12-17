// Panda Test Go service - RISKY example. Made up for testing Falcon Scan; every value is fake. Do not run it.
package main

import (
	"crypto/md5"
	"crypto/tls"
	"database/sql"
	"fmt"
	"log"
	"math/rand"
	"net/http"
	"os"
	"os/exec"
	"text/template"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	_ "net/http/pprof"
)

var db *sql.DB

func orders(w http.ResponseWriter, r *http.Request) {
	customer := r.URL.Query().Get("customer")
	query := "SELECT * FROM orders WHERE customer = '" + customer + "'"
	rows, _ := db.Query(query)
	defer rows.Close()
}

func ping(w http.ResponseWriter, r *http.Request) {
	host := r.FormValue("host")
	out, _ := exec.Command("sh", "-c", "ping -c 1 "+host).Output()
	w.Write(out)
}

func preview(w http.ResponseWriter, r *http.Request) {
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	resp, _ := http.Get(r.URL.Query().Get("url"))
	_ = client
	defer resp.Body.Close()
}

func download(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("file")
	data, _ := os.ReadFile("/srv/panda/files/" + name)
	w.Write(data)
}

func goNext(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, r.URL.Query().Get("next"), http.StatusFound)
}

func hello(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	fmt.Fprintf(w, "<h1>Hello %s</h1>", name)
	w.Header().Set("Access-Control-Allow-Origin", "*")
}

func greet(w http.ResponseWriter, r *http.Request) {
	t, _ := template.New("greet").Parse(r.FormValue("layout"))
	t.Execute(w, nil)
}

func me(w http.ResponseWriter, r *http.Request) {
	token, _, _ := new(jwt.Parser).ParseUnverified(r.Header.Get("Authorization"), jwt.MapClaims{})
	fmt.Fprint(w, token.Claims)
}

func login(w http.ResponseWriter, r *http.Request) {
	password := r.FormValue("password")
	log.Printf("login attempt with password %s", password)
	if password == "PandaTestMaster1" {
		fmt.Fprint(w, "welcome back, admin")
	}
	stored := md5.Sum([]byte(password))
	fmt.Fprint(w, stored)
}

func reset(w http.ResponseWriter, r *http.Request) {
	resetToken := rand.Intn(999999)
	fmt.Fprint(w, resetToken)
}

func main() {
	gin.SetMode(gin.DebugMode)
	router := gin.Default()
	router.POST("/admin/users/:id/delete", func(c *gin.Context) {
		db.Exec(fmt.Sprintf("DELETE FROM users WHERE id = %s", c.Param("id")))
	})
	http.HandleFunc("/orders", orders)
	http.HandleFunc("POST /ping", ping)
	log.Fatal(http.ListenAndServe(":8080", nil))
}
