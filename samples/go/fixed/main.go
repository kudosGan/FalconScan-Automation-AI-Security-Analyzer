// Panda Test Go service - FIXED example. Made up for testing Falcon Scan; every value is fake.
package main

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

var db *sql.DB
var page = template.Must(template.New("hello").Parse("<h1>Hello {{.}}</h1>"))
var allowedHost = regexp.MustCompile(`^[a-z0-9.-]+\.panda-test\.example\.invalid$`)

func orders(w http.ResponseWriter, r *http.Request) {
	rows, _ := db.Query("SELECT * FROM orders WHERE customer = $1", r.URL.Query().Get("customer"))
	defer rows.Close()
}

func ping(w http.ResponseWriter, r *http.Request) {
	host := r.FormValue("host")
	if !allowedHost.MatchString(host) {
		http.Error(w, "host not allowed", http.StatusBadRequest)
		return
	}
	out, _ := exec.Command("ping", "-c", "1", host).Output()
	w.Write(out)
}

func download(w http.ResponseWriter, r *http.Request) {
	name := filepath.Base(r.URL.Query().Get("file"))
	data, _ := os.ReadFile(filepath.Join("/srv/panda/files", name))
	w.Write(data)
}

func goNext(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/orders", http.StatusFound)
}

func hello(w http.ResponseWriter, r *http.Request) {
	page.Execute(w, r.URL.Query().Get("name"))
}

func me(w http.ResponseWriter, r *http.Request) {
	key, _ := os.ReadFile("/run/secrets/jwt_key")
	token, err := jwt.Parse(r.Header.Get("Authorization"), func(t *jwt.Token) (interface{}, error) {
		return key, nil
	}, jwt.WithValidMethods([]string{"HS256"}))
	if err != nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	fmt.Fprint(w, token.Claims)
}

func login(w http.ResponseWriter, r *http.Request) {
	log.Printf("login attempt for %s", r.FormValue("username"))
	stored, _ := bcrypt.GenerateFromPassword([]byte(r.FormValue("password")), bcrypt.DefaultCost)
	fmt.Fprint(w, len(stored))
}

func reset(w http.ResponseWriter, r *http.Request) {
	buf := make([]byte, 32)
	rand.Read(buf)
	resetToken := hex.EncodeToString(buf)
	fmt.Fprint(w, resetToken)
}

func main() {
	router := gin.New()
	router.Use(authRequired())
	router.POST("/admin/users/:id/delete", func(c *gin.Context) {
		id, err := strconv.Atoi(c.Param("id"))
		if err == nil {
			db.Exec("DELETE FROM users WHERE id = $1", id)
		}
	})
	http.HandleFunc("/orders", orders)
	log.Fatal(http.ListenAndServe(":8080", nil))
}
